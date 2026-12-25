//! Programs for .NET, in C#, Visual Basic and PowerShell: the present classes
//! of `System.Security.Cryptography` and `System.Net.Security`, beyond the
//! tables of [`super::calls`]. The names are in [`super::dotnet_tables`].
//!
//! The places of the arguments, and what is taken where one is missing, are
//! from the library itself, <https://github.com/dotnet/runtime>.
//!
//! An algorithm is often given by a constant (`HashAlgorithmName.SHA256`) that
//! a field of the class holds. Such a name is followed where the file gives it
//! one value only. A constant that no call of the tables takes is reported by
//! itself.

use std::collections::HashMap;
use std::ops::Range;

use super::dotnet_names::{Names, Worth};
use super::dotnet_tables::{
    with_one_use, CLASSES, CNG, COMPOSITES, COMPOSITE_KEMS, CURVES, FOR_ENCRYPTION, FOR_SIGNATURES,
    HASHES, IN_ONE_CALL, OF_KEY_STORES, OF_PASSWORDS, OF_XML, PARAMETER_SETS, RSA15_OF_XML,
    SIGNERS, VERSIONS, WORDS,
};
use super::facts::What;
use super::more::Allowed;
use super::python::{bytes_of_hash, cipher, known};
use super::split::Kind;
use super::{
    calls, functions_of, meanings, number, AlgorithmSpec, Arguments, Code, Family, Function,
    Language, AT_RUN_TIME,
};
use crate::knowledge::{names, oids};
use crate::model::{Class, Mode, ProtocolType};

/// How deep a name is followed.
const MOST_DEPTH: u32 = 5;

/// How far behind the call that makes a cipher its settings are looked for.
const MOST_BEHIND: usize = 600;

/// The names of `using static` that are held.
const MOST_STATIC: usize = 100;

/// What a file says about its own names.
#[derive(Debug, Default)]
pub(super) struct Dotnet {
    pub(super) names: Names,
    /// The classes of `using static`
    statics: Vec<String>,
    /// The functions of the file that give a yes or a no, and whether each of
    /// that name only says yes
    pub(super) answers: HashMap<String, bool>,
    /// The names that only say what a program takes out of a value (`x &=
    /// ~off`): gathered when they are first asked for
    pub(super) taken_out: std::cell::OnceCell<std::collections::HashSet<String>>,
}

/// What an argument names, and the tokens that say so.
#[derive(Debug, Clone, PartialEq)]
struct Said {
    name: String,
    tokens: Vec<usize>,
}

impl Said {
    fn new(name: &str, at: usize) -> Self {
        Self {
            name: name.to_string(),
            tokens: vec![at],
        }
    }
}

impl<'a> Code<'a> {
    pub(super) fn is_dotnet(&self) -> bool {
        matches!(
            self.language,
            Language::CSharp | Language::Basic | Language::PowerShell
        )
    }

    /// `using static System.Security.Cryptography.SHA256;`
    pub(super) fn static_class(&mut self, at: usize) {
        let end = (at..at + 30).find(|place| self.is_sign(*place, ";"));
        let class = end
            .and_then(|end| end.checked_sub(1))
            .and_then(|last| self.word(last));
        if let Some(class) = class.filter(|_| self.dotnet.statics.len() < MOST_STATIC) {
            self.dotnet.statics.push(class.to_string());
        }
    }

    // ---- expressions

    /// A part without the name of its argument, line ends and brackets around
    /// it.
    fn bare(&self, part: Range<usize>) -> Range<usize> {
        let mut from = self.next(part.start);
        let mut to = part.end;
        // `hashAlgorithm: ...`, `hashAlgorithm:=...`
        if self.kind(from) == Some(Kind::Word)
            && self.is_sign(from + 1, ":")
            && !self.is_sign(from + 2, ":")
            && from + 2 < to
        {
            from = self.next(from + 2);
            if self.is_sign(from, "=") {
                from = self.next(from + 1);
            }
        }
        while to > from && self.kind(to - 1) == Some(Kind::LineEnd) {
            to -= 1;
        }
        for _ in 0..8 {
            if to > from + 1 && self.is_sign(from, "(") && self.closes(from) == Some(to - 1) {
                from = self.next(from + 1);
                to -= 1;
            }
        }
        from.min(to)..to
    }

    /// The name that a part is, with its last token.
    fn whole_name(&self, part: &Range<usize>) -> Option<(Vec<&'a str>, usize)> {
        let last = part.end.checked_sub(1).filter(|last| *last >= part.start)?;
        self.word(last)?;
        let (parts, start) = self.path(last);
        (start == part.start).then_some((parts, last))
    }

    /// The text that a part is.
    fn whole_text(&self, part: &Range<usize>) -> Option<&'a str> {
        (part.end == part.start + 1)
            .then(|| self.plain_text(part.start))
            .flatten()
    }

    fn row<T: Copy>(&self, table: &[(&'static str, T)], name: &str) -> Option<T> {
        table
            .iter()
            .find(|(known, _)| self.same(known, name))
            .map(|(_, value)| *value)
    }

    /// A name as the library writes it, where the language takes capital and
    /// small letters for the same.
    fn spelled<'n>(&self, name: &'n str) -> &'n str {
        if !self.language.any_case() {
            return name;
        }
        WORDS
            .iter()
            .chain(CLASSES)
            .find(|known| known.eq_ignore_ascii_case(name))
            .copied()
            .unwrap_or(name)
    }

    /// The class that a name stands for: `using Hash = ...`.
    fn class_named(&self, name: &str) -> String {
        self.imports
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }

    /// Whether a constant or a call is one of a class, also where `using
    /// static` leaves the class out.
    fn owned_by(&self, parts: &[&str], class: &str) -> bool {
        let owner = parts.len().checked_sub(2).and_then(|n| parts.get(n));
        match owner {
            Some(owner) => self.same(&self.class_named(owner), class),
            None => {
                self.dotnet.statics.iter().any(|known| known == class)
                    && !parts
                        .last()
                        .is_some_and(|name| self.own.contains(&self.folded(name)))
            }
        }
    }

    /// The hash that an argument names.
    fn hash_given(&self, part: Range<usize>, depth: u32) -> Option<Said> {
        if depth > MOST_DEPTH {
            return None;
        }
        let part = self.bare(part);
        if let Some((parts, at)) = self.whole_name(&part) {
            if self.owned_by(&parts, "HashAlgorithmName") {
                return Some(Said::new(self.row(HASHES, parts.last()?)?, at));
            }
            // `KeyDerivationPrf` of ASP.NET Core
            if self.owned_by(&parts, "KeyDerivationPrf") {
                let hash = ["HMACSHA1", "HMACSHA256", "HMACSHA512"]
                    .into_iter()
                    .find(|name| self.same(name, parts.last().copied().unwrap_or("")))
                    .and_then(|name| self.row(HASHES, name.strip_prefix("HMAC")?))?;
                return Some(Said::new(hash, at));
            }
            return self.hash_given(self.one_value(&parts, at)?, depth + 1);
        }
        // `new HashAlgorithmName("SHA256")`
        if self.is_word(part.start, "new") {
            let open = (part.start..part.end).find(|at| self.is_sign(*at, "("))?;
            let class = open.checked_sub(1)?;
            let text = self.plain_text(open + 1)?;
            let ends = self.closes(open) == Some(open + 2);
            if self.is_word(class, "HashAlgorithmName") && ends && is_hash(text) {
                return Some(Said::new(text, class));
            }
        }
        None
    }

    /// The hash that the older classes are given in one of several ways:
    /// `"SHA256"`, `CryptoConfig.MapNameToOID("SHA1")`, `new SHA1Managed()`, a
    /// variable that holds such an object.
    fn hash_given_in_old_ways(&self, part: Range<usize>) -> Option<Said> {
        if let Some(said) = self.hash_given(part.clone(), 0) {
            return Some(said);
        }
        let part = self.bare(part);
        if let Some(text) = self.whole_text(&part) {
            return is_hash(text).then(|| Said::new(text, part.start));
        }
        if let Some((parts, at)) = self.whole_name(&part) {
            if let Some(value) = self.one_value(&parts, at) {
                if let Some(text) = self.whole_text(&self.bare(value)) {
                    return is_hash(text).then(|| Said::new(text, at));
                }
            }
            let class = self.class_of_name(&parts, at)?;
            return Some(Said::new(self.hash_of_class(class)?, at));
        }
        let open = (part.start..part.end).find(|at| self.is_sign(*at, "("))?;
        let last = open.checked_sub(1)?;
        if self.closes(open) != part.end.checked_sub(1) {
            return None;
        }
        if self.is_word(last, "MapNameToOID") {
            let text = self.plain_text(open + 1).filter(|text| is_hash(text))?;
            return Some(Said::new(text, last));
        }
        let class = self.class_of_value(&part)?;
        Some(Said::new(self.hash_of_class(class)?, last))
    }

    /// The hash of a class for HMAC: `HMACSHA256`.
    fn hash_of_hmac(&self, class: &str) -> Option<&'static str> {
        let (_, hash) = HASHES.iter().find(|(name, _)| {
            class
                .get(..4)
                .is_some_and(|word| word.eq_ignore_ascii_case("HMAC"))
                && class
                    .get(4..)
                    .is_some_and(|rest| rest.eq_ignore_ascii_case(name))
        })?;
        Some(*hash)
    }

    /// The hash function that a class is.
    fn hash_of_class(&self, class: &str) -> Option<&'static str> {
        calls::DOTNET_CLASSES
            .iter()
            .find(|(known, _)| self.same(known, class))
            .map(|(_, algorithm)| *algorithm)
            .filter(|algorithm| is_hash(algorithm))
    }

    /// The padding of RSA that an argument names, as the name of the scheme:
    /// `RSASignaturePadding.Pss`, `RSAEncryptionPadding.OaepSHA256`.
    fn padding_given(&self, part: Range<usize>, encrypts: bool, depth: u32) -> Option<Said> {
        if depth > MOST_DEPTH {
            return None;
        }
        let (class, table, makes) = if encrypts {
            ("RSAEncryptionPadding", FOR_ENCRYPTION, "CreateOaep")
        } else {
            ("RSASignaturePadding", FOR_SIGNATURES, "CreatePss")
        };
        let part = self.bare(part);
        if let Some((parts, at)) = self.whole_name(&part) {
            if self.owned_by(&parts, class) {
                return Some(Said::new(self.row(table, parts.last()?)?, at));
            }
            return self.padding_given(self.one_value(&parts, at)?, encrypts, depth + 1);
        }
        let open = (part.start..part.end).find(|at| self.is_sign(*at, "("))?;
        let last = open.checked_sub(1)?;
        if self.closes(open) != part.end.checked_sub(1)
            || !self.is_word(last, makes)
            || !self.owned_by(&self.path(last).0, class)
        {
            return None;
        }
        if !encrypts {
            return Some(Said::new("RSA-PSS", last));
        }
        match self.hash_given(open + 1..part.end - 1, depth + 1) {
            Some(mut hash) => {
                hash.name = format!("RSA-OAEP-{}", hash.name);
                hash.tokens.push(last);
                Some(hash)
            }
            None => Some(Said::new("RSAES-OAEP", last)),
        }
    }

    /// The number that an argument is.
    fn count_given(&self, part: Range<usize>, depth: u32) -> Option<u32> {
        if depth > MOST_DEPTH {
            return None;
        }
        let part = self.bare(part);
        if part.end == part.start + 1 && self.kind(part.start) == Some(Kind::Number) {
            return number(self.text(part.start));
        }
        if let Some((parts, at)) = self.whole_name(&part) {
            return self.count_given(self.one_value(&parts, at)?, depth + 1);
        }
        // `256 / 8`, `16 * 1024`; no more than one sign.
        let mut signs = (part.start + 1..part.end.min(part.start + 40)).filter(|at| {
            self.kind(*at) == Some(Kind::Sign) && !matches!(self.text(*at), "." | "(" | ")")
        });
        let sign = signs.next().filter(|_| signs.next().is_none())?;
        let first = self.count_given(part.start..sign, depth + 1)?;
        let second = self.count_given(sign + 1..part.end, depth + 1)?;
        match self.text(sign) {
            "*" => first.checked_mul(second),
            "/" => first.checked_div(second),
            "+" => first.checked_add(second),
            _ => None,
        }
    }

    /// The number of bytes that an argument has: `new byte[32]`,
    /// `RandomNumberGenerator.GetBytes(32)`, `SHA256.HashData(text)`.
    fn bytes_in(&self, part: Range<usize>, depth: u32) -> Option<u32> {
        if depth > MOST_DEPTH {
            return None;
        }
        let part = self.bare(part);
        if let Some((parts, at)) = self.whole_name(&part) {
            return self.bytes_in(self.one_value(&parts, at)?, depth + 1);
        }
        let last = part.end.checked_sub(1)?;
        if self.is_word(part.start, "new") && self.is_word(part.start + 1, "byte") {
            let open = part.start + 2;
            if self.is_sign(open, "[") && self.closes(open) == Some(last) {
                return self.count_given(open + 1..last, depth + 1);
            }
            // The number in Visual Basic is that of the last byte, counted
            // from 0: `New Byte(31) {}`.
            let close = self.closes(open)?;
            let empty = self.is_sign(close + 1, "{") && close + 2 == last;
            if self.language == Language::Basic && self.is_sign(open, "(") && empty {
                return self.count_given(open + 1..close, depth + 1)?.checked_add(1);
            }
            return None;
        }
        // One call, up to the end of the part.
        let open = self.opens(last).filter(|open| *open > part.start)?;
        let name = open.checked_sub(1)?;
        let (parts, start) = self.path(name);
        if start != part.start {
            return None;
        }
        let given = self.arguments(name);
        let owner = parts
            .len()
            .checked_sub(2)
            .and_then(|owner| parts.get(owner))
            .copied()
            .unwrap_or("");
        let length = match (self.spelled(owner), self.spelled(parts.last()?)) {
            // The bytes of a number or of a text.
            (class, "GetBytes")
                if self.same(class, "BitConverter")
                    || parts.iter().any(|part| part.contains("Encoding")) =>
            {
                return None;
            }
            (_, "GetBytes") if given.len() == 1 => given.first(),
            ("HKDF", "DeriveKey" | "Expand") => given.get(2),
            ("Rfc2898DeriveBytes", "Pbkdf2") if given.len() == 5 => given.get(4),
            (class, "HashData") => {
                return bytes_of_hash(self.hash_of_class(class)?);
            }
            _ => return None,
        };
        self.count_given(length?.clone(), depth + 1)
    }

    /// The curve that an argument names: `ECCurve.NamedCurves.nistP256`,
    /// `ECCurve.CreateFromFriendlyName("secp256k1")`.
    fn curve_given(&self, part: Range<usize>, depth: u32) -> Option<Said> {
        if depth > MOST_DEPTH {
            return None;
        }
        let part = self.bare(part);
        if let Some((parts, at)) = self.whole_name(&part) {
            if self.owned_by(&parts, "NamedCurves") {
                let last = parts.last()?;
                let name = CURVES.iter().find(|curve| self.same(curve, last))?;
                return Some(Said::new(name, at));
            }
            return self.curve_given(self.one_value(&parts, at)?, depth + 1);
        }
        let open = (part.start..part.end).find(|at| self.is_sign(*at, "("))?;
        let last = open.checked_sub(1)?;
        let makes = ["CreateFromFriendlyName", "CreateFromValue", "CreateFromOid"]
            .iter()
            .any(|name| self.is_word(last, name));
        if !makes
            || self.closes(open) != part.end.checked_sub(1)
            || !self.owned_by(&self.path(last).0, "ECCurve")
        {
            return None;
        }
        let text = (open + 1..part.end).find_map(|at| self.plain_text(at))?;
        let name = match names::curve_text(text) {
            Some(names::CurveText::Named(curve)) => curve.name().to_string(),
            Some(names::CurveText::Held(name)) => name,
            _ => match oids::curve(text)? {
                (Some(curve), _) => curve.name().to_string(),
                (None, name) => name.to_string(),
            },
        };
        Some(Said::new(&name, last))
    }

    /// The mode that a value names: `CipherMode.CBC`, `'CBC'`.
    fn mode_given(&self, part: Range<usize>, depth: u32) -> Option<Mode> {
        if depth > MOST_DEPTH {
            return None;
        }
        let part = self.bare(part);
        if let Some(text) = self.whole_text(&part) {
            return names::mode(text);
        }
        let (parts, at) = self.whole_name(&part)?;
        if self.owned_by(&parts, "CipherMode") {
            return names::mode(parts.last()?);
        }
        self.mode_given(self.one_value(&parts, at)?, depth + 1)
    }

    /// The argument with a name, or the one at its place.
    fn at_place(&self, given: &Arguments, place: usize, name: &str) -> Option<Range<usize>> {
        let name_of = |part: &Range<usize>| {
            let at = self.next(part.start);
            (self.is_sign(at + 1, ":") && !self.is_sign(at + 2, ":"))
                .then(|| self.word(at))
                .flatten()
        };
        for part in given {
            if name_of(part).is_some_and(|given| self.same(given, name)) {
                return Some(part.clone());
            }
        }
        let before = given.get(..=place)?;
        before
            .last()
            .filter(|_| before.iter().all(|part| name_of(part).is_none()))
            .cloned()
    }

    // ---- calls

    /// A word that may name something of this module. `true` where it was
    /// read.
    pub(super) fn word_of_dotnet(
        &mut self,
        at: usize,
        start: usize,
        parts: &[&str],
        called: bool,
    ) -> bool {
        let Some((last, owners)) = parts.split_last() else {
            return false;
        };
        let owner = owners.last().map(|owner| self.class_named(owner));
        // A class of the file itself.
        if owner
            .as_ref()
            .is_some_and(|owner| self.own.contains(&self.folded(owner)))
        {
            return false;
        }
        // `[X]::new(...)` of PowerShell, `X x = new(...)` of C#
        if self.same(last, "new") && called {
            return match owner {
                Some(class) => self.new_of_dotnet(at, &class),
                None => self.type_of_new(at).is_some_and(|class| {
                    !self.own.contains(class)
                        && (self.new_of_dotnet(at, class) || self.created(at, &[class]))
                }),
            };
        }
        let new = self
            .before(start)
            .is_some_and(|before| self.is_word(before, "new"))
            || (self.language == Language::PowerShell && self.object_of_powershell(start));
        if new {
            let class = if owners.is_empty() {
                self.class_named(last)
            } else {
                (*last).to_string()
            };
            return !self.own.contains(&self.folded(&class)) && self.new_of_dotnet(at, &class);
        }
        if called {
            if owners.is_empty() && self.own.contains(&self.folded(last)) {
                return false;
            }
            let owner = owner.or_else(|| self.static_owner(last));
            return self.call_of_dotnet(at, start, owner.as_deref().unwrap_or(""), last, owners);
        }
        self.setting_of_dotnet(at, last, owners) || self.constant_of_dotnet(at, start, parts)
    }

    /// `AesGcm cipher = new(key);`: the type in front of the name.
    fn type_of_new(&self, at: usize) -> Option<&'a str> {
        let mut name = at.checked_sub(2)?;
        if self.language != Language::CSharp || !self.is_sign(name + 1, "=") {
            return None;
        }
        // `X Name { get; } = new(...)`
        if let Some(open) = self.opens(name).filter(|open| self.is_sign(*open, "{")) {
            name = open.checked_sub(1)?;
        }
        if self.kind(name) != Some(Kind::Word) {
            return None;
        }
        let mut class = name.checked_sub(1)?;
        if self.is_sign(class, "?") {
            class = class.checked_sub(1)?;
        }
        self.word(class)
    }

    /// The class of `using static` that has a call of this name.
    fn static_owner(&self, name: &str) -> Option<String> {
        let class = self.dotnet.statics.iter().find(|class| {
            matches!(
                (class.as_str(), name),
                ("Rfc2898DeriveBytes", "Pbkdf2")
                    | ("HKDF", "DeriveKey" | "Expand" | "Extract")
                    | ("SP800108HmacCounterKdf", "DeriveBytes")
                    | (
                        "CryptographicOperations",
                        "HashData" | "HmacData" | "VerifyHmac"
                    )
                    | ("IncrementalHash", "CreateHash" | "CreateHMAC")
            ) || (matches!(
                name,
                "HashData" | "Create" | "TryHashData" | "HashDataAsync"
            ) && calls::DOTNET_CLASSES
                .iter()
                .any(|(known, _)| known == class))
        });
        class.cloned()
    }

    /// The class of the object that a method is called of.
    fn class_of_object(&self, at: usize, start: usize, owners: &[&str]) -> Option<&'a str> {
        if owners.last() != Some(&"") {
            return self.class_of_name(owners, at);
        }
        // `certificate.GetECDsaPrivateKey()!.SignData(...)`
        let mut end = start;
        if self.is_sign(end, "!") {
            end = end.checked_sub(1)?;
            if self.word(end).is_some() {
                return self.class_of_name(&self.path(end).0, end);
            }
            end = self.opens(end)?;
        }
        self.class_of_call(end.checked_sub(1)?)
    }

    /// Whether the object of a method comes from a caller or from another
    /// file, so that nothing here says how it is made.
    fn comes_from_outside(&self, owners: &[&str], at: usize) -> bool {
        self.declared(owners, at)
            .is_some_and(|have| !matches!(have.worth, Worth::One(_)))
    }

    /// Add what a call says, and take the constants that it was given.
    fn found_in_dotnet(
        &mut self,
        at: usize,
        name: &str,
        function: Option<Function>,
        symbol: &str,
        taken: &[&Option<Said>],
    ) {
        for said in taken.iter().filter_map(|said| said.as_ref()) {
            self.used.extend(said.tokens.iter().copied());
        }
        self.add(at, known(name), function, symbol.to_string(), false);
    }

    /// `{base}-{hash}`, or the base alone where the file does not say the
    /// hash.
    fn with_the_hash(base: &str, hash: Option<&Said>) -> String {
        match hash {
            Some(hash) if base.is_empty() => hash.name.clone(),
            Some(hash) => format!("{base}-{}", hash.name),
            None => base.to_string(),
        }
    }

    /// A hash, or something made of one.
    fn hash_in_dotnet(
        &mut self,
        at: usize,
        base: &str,
        part: Option<Range<usize>>,
        function: Function,
        symbol: &str,
    ) {
        let open = self.is_open_hash(part.as_ref());
        let hash = part.and_then(|part| self.hash_given(part, 0));
        let name = Self::with_the_hash(base, hash.as_ref());
        if name.is_empty() {
            let unknown = AlgorithmSpec::unknown(AT_RUN_TIME);
            self.add(at, unknown, Some(function), symbol.to_string(), false);
            return;
        }
        self.found_in_dotnet(at, &name, Some(function), symbol, &[&hash]);
        if open {
            self.hash_is_open();
        }
    }

    /// Whether an argument is there for a hash, and a variable holds which one
    /// it is: no name that this tool only does not know.
    fn is_open_hash(&self, part: Option<&Range<usize>>) -> bool {
        let Some(part) = part.map(|part| self.bare(part.clone())) else {
            return false;
        };
        if self.hash_given(part.clone(), 0).is_some() {
            return false;
        }
        if let Some((parts, _)) = self.whole_name(&part) {
            return !["HashAlgorithmName", "KeyDerivationPrf"]
                .iter()
                .any(|class| self.owned_by(&parts, class));
        }
        // `new HashAlgorithmName("...")`
        let text = part.end.checked_sub(2);
        !(self.is_word(part.start, "new") && text.is_some_and(|at| self.plain_text(at).is_some()))
    }

    /// `new X(...)`. `true` where it was read.
    fn new_of_dotnet(&mut self, at: usize, class: &str) -> bool {
        let given = if self.is_sign(at + 1, "(") {
            self.arguments(at)
        } else {
            Arguments::new()
        };
        let class = self.spelled(class);
        let symbol = format!("new {class}");
        // One algorithm, whatever the call says.
        let simple = match class {
            "ChaCha20Poly1305" if !self.bouncy => Some(("ChaCha20-Poly1305", None)),
            _ => with_one_use(class).map(|(name, function)| (name, Some(function))),
        };
        if let Some((name, function)) = simple {
            self.add(at, known(name), function, symbol, false);
            return true;
        }
        match class {
            "AesGcm" | "AesCcm" => {
                let mode = class.strip_prefix("Aes").map(str::to_ascii_uppercase);
                let key = self.at_place(&given, 0, "key");
                let length = key.and_then(|key| self.bytes_in(key, 0));
                let spec = cipher("AES", length, mode.as_deref());
                self.add(at, spec, None, symbol, false);
            }
            "RSACryptoServiceProvider" | "RSACng" | "RSAOpenSsl" => {
                self.sized_key(at, "RSA", &given, symbol);
            }
            "DSACryptoServiceProvider" | "DSACng" | "DSAOpenSsl" => {
                self.sized_key(at, "DSA", &given, symbol);
            }
            "Rfc2898DeriveBytes" => self.pbkdf2_object(at, &given, &symbol),
            "SP800108HmacCounterKdf" => {
                let hash = self.at_place(&given, 1, "hashAlgorithm");
                self.hash_in_dotnet(at, "HMAC", hash, Function::Keyderive, &symbol);
            }
            "CertificateRequest" => {
                return self.signs_with(at, &given, 1, &symbol);
            }
            "CoseSigner" => return self.signs_with(at, &given, 0, &symbol),
            "PbeParameters" => return self.password_parameters(at, &given, &symbol),
            "ECDsaCng" | "ECDiffieHellmanCng" => {
                let base = if class == "ECDsaCng" { "ECDSA" } else { "ECDH" };
                let Some(part) = given.first().cloned() else {
                    return false;
                };
                let size = self.count_given(part.clone(), 0);
                let curve = self.curve_given(part, 0);
                let name = match (size, &curve) {
                    (Some(size @ (256 | 384 | 521)), _) => format!("{base}-P-{size}"),
                    (_, Some(curve)) => format!("{base}-{}", curve.name),
                    _ => return false,
                };
                self.found_in_dotnet(at, &name, None, &symbol, &[&curve]);
            }
            "EncryptionMethod" => {
                let text = given.first().and_then(|part| {
                    let part = self.bare(part.clone());
                    self.whole_text(&part)
                });
                return text.is_some_and(|text| self.name_of_xml(at, text, &symbol));
            }
            "SslStream" => {
                self.fact(at, symbol.clone(), What::Connects(ProtocolType::Tls));
                let check = self.at_place(&given, 2, "userCertificateValidationCallback");
                if check.is_some_and(|check| self.always_true(self.bare(check).start)) {
                    self.nobody_checked(at, symbol);
                }
            }
            "CipherSuitesPolicy" => {
                let end = self.closes(at + 1).unwrap_or(at).min(at + 2_000);
                let suites: Vec<String> = (at..end)
                    .filter(|place| {
                        self.is_word(*place, "TlsCipherSuite") && self.is_sign(place + 1, ".")
                    })
                    .filter_map(|place| self.word(place + 2))
                    .map(str::to_string)
                    .take(400)
                    .collect();
                if suites.is_empty() {
                    return false;
                }
                self.fact(at, symbol, What::Suites(".NET", suites));
            }
            _ => return false,
        }
        true
    }

    /// A key whose size is the first argument, or a setting behind the call.
    fn sized_key(&mut self, at: usize, name: &str, given: &Arguments, symbol: String) {
        let size = self
            .at_place(given, 0, "keySizeInBits")
            .or_else(|| self.at_place(given, 0, "dwKeySize"))
            .and_then(|part| self.count_given(part, 0))
            .filter(|size| (384..=16_384).contains(size));
        let mut spec = known(name).maybe_bits(size);
        if given.is_empty() {
            spec = self.settings_of_dotnet(at, spec);
        }
        self.add(at, spec, None, symbol, false);
    }

    /// `new Rfc2898DeriveBytes(password, salt[, iterations[, hash]])`: 1000
    /// iterations and SHA-1 where the call does not say others.
    fn pbkdf2_object(&mut self, at: usize, given: &Arguments, symbol: &str) {
        let rounds = self.at_place(given, 2, "iterations");
        let hash = self.at_place(given, 3, "hashAlgorithm");
        let sha1 = hash.is_none() && given.len() < 4;
        let count = match rounds {
            Some(rounds) => self.count_given(rounds, 0),
            None => (given.len() == 2).then_some(1000),
        };
        // `kdf.IterationCount = 10000` behind it
        let variable = self.variable_of(at);
        let count = match variable.and_then(|name| self.set_behind(at, name, "IterationCount")) {
            Some(value) => self.count_given(value, 0),
            None => count,
        };
        let open = self.is_open_hash(hash.as_ref());
        let hash = hash.and_then(|hash| self.hash_given(hash, 0));
        let name = if sha1 {
            "PBKDF2-HMAC-SHA-1".to_string()
        } else {
            Self::with_the_hash("PBKDF2-HMAC", hash.as_ref())
        };
        self.found_in_dotnet(at, &name, Some(Function::Keyderive), symbol, &[&hash]);
        self.with_iterations(count);
        if open {
            self.hash_is_open();
        }
    }

    /// `Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, hash, length)`,
    /// or with a place for the result before the iterations.
    fn pbkdf2_call(&mut self, at: usize, given: &Arguments, symbol: &str) {
        let place = (0..given.len()).find(|place| {
            given
                .get(*place)
                .is_some_and(|part| self.hash_given(part.clone(), 0).is_some())
        });
        let hash = place
            .and_then(|place| given.get(place).cloned())
            .and_then(|hash| self.hash_given(hash, 0));
        let rounds = self
            .at_place(given, usize::MAX - 1, "iterations")
            .or_else(|| {
                let before = place.and_then(|place| place.checked_sub(1)).unwrap_or(2);
                given.get(before).cloned()
            });
        let count = rounds.and_then(|rounds| self.count_given(rounds, 0));
        let name = Self::with_the_hash("PBKDF2-HMAC", hash.as_ref());
        // The hash is the last argument, or the one before the length.
        let open = hash.is_none()
            && given.len() == 5
            && [3, 4]
                .iter()
                .all(|place| self.is_open_hash(given.get(*place)));
        self.found_in_dotnet(at, &name, Some(Function::Keyderive), symbol, &[&hash]);
        self.with_iterations(count);
        if open {
            self.hash_is_open();
        }
    }

    /// `KeyDerivation.Pbkdf2(password, salt, prf, iterations, length)` of
    /// ASP.NET Core, <https://github.com/dotnet/aspnetcore>
    /// (`src/DataProtection/Cryptography.KeyDerivation/src`).
    fn pbkdf2_of_aspnet(&mut self, at: usize, given: &Arguments, symbol: &str) {
        let hash = self.at_place(given, 2, "prf");
        let open = self.is_open_hash(hash.as_ref());
        let hash = hash.and_then(|part| self.hash_given(part, 0));
        let count = self
            .at_place(given, 3, "iterationCount")
            .and_then(|part| self.count_given(part, 0));
        let name = Self::with_the_hash("PBKDF2-HMAC", hash.as_ref());
        self.found_in_dotnet(at, &name, Some(Function::Keyderive), symbol, &[&hash]);
        self.with_iterations(count);
        if open {
            self.hash_is_open();
        }
    }

    /// `new PbeParameters(cipher, hash, iterations)`
    fn password_parameters(&mut self, at: usize, given: &Arguments, symbol: &str) -> bool {
        let part = self.at_place(given, 0, "encryptionAlgorithm");
        let Some(part) = part.map(|part| self.bare(part)) else {
            return false;
        };
        let row = self.whole_name(&part).and_then(|(parts, _)| {
            let last = *parts.last()?;
            OF_PASSWORDS
                .iter()
                .find(|(name, _, _)| self.same(name, last))
                .filter(|_| self.owned_by(&parts, "PbeEncryptionAlgorithm"))
        });
        let Some((_, cipher, derives)) = row else {
            return false;
        };
        let hash = self.at_place(given, 1, "hashAlgorithm");
        let open = self.is_open_hash(hash.as_ref());
        let hash = hash.and_then(|part| self.hash_given(part, 0));
        let count = self
            .at_place(given, 2, "iterationCount")
            .and_then(|part| self.count_given(part, 0));
        self.found_in_dotnet(at, cipher, Some(Function::Encrypt), symbol, &[]);
        let name = Self::with_the_hash(derives, hash.as_ref());
        self.found_in_dotnet(at, &name, Some(Function::Keyderive), symbol, &[&hash]);
        self.with_iterations(count);
        if open {
            self.hash_is_open();
        }
        true
    }

    /// A new object that signs, by the hash and the padding among its
    /// arguments, and by the class of the key where the file says it.
    fn signs_with(&mut self, at: usize, given: &Arguments, key: usize, symbol: &str) -> bool {
        let class = given
            .get(key)
            .map(|part| self.bare(part.clone()))
            .and_then(|part| match self.whole_name(&part) {
                Some((parts, at)) => self.class_of_name(&parts, at),
                None => self.class_of_value(&part),
            });
        self.signature(at, given, class, Function::Sign, symbol)
    }

    /// A call that signs or checks a signature. `true` where the file says
    /// with what.
    fn signature(
        &mut self,
        at: usize,
        given: &Arguments,
        class: Option<&str>,
        function: Function,
        symbol: &str,
    ) -> bool {
        let padding = given
            .iter()
            .find_map(|part| self.padding_given(part.clone(), false, 0));
        let mut hash = given
            .iter()
            .find_map(|part| self.hash_given(part.clone(), 0));
        let signer = class.and_then(|class| self.row(SIGNERS, class));
        // The methods of this class that take no padding use this one only.
        let older = padding.is_none()
            && class.is_some_and(|class| self.same(class, "RSACryptoServiceProvider"));
        if older && hash.is_none() {
            hash = given
                .iter()
                .skip(1)
                .find_map(|part| self.hash_given_in_old_ways(part.clone()));
        }
        let base = match (&padding, signer) {
            (Some(padding), _) => padding.name.clone(),
            (None, _) if older => "RSASSA-PKCS1-v1_5".to_string(),
            (None, Some("RSA") | None) => String::new(),
            (None, Some(signer)) => signer.to_string(),
        };
        let mut name = Self::with_the_hash(&base, hash.as_ref());
        if name.is_empty() || (padding.is_none() && hash.is_none() && !older) {
            return false;
        }
        if names::parse(&name).is_none() {
            name = base;
        }
        let symbol = match &hash {
            Some(_) => format!("{symbol} with {}", known(&name).name()),
            None => symbol.to_string(),
        };
        self.found_in_dotnet(at, &name, Some(function), &symbol, &[&hash, &padding]);
        true
    }

    /// `rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256)`,
    /// `provider.Encrypt(data, true)`: `true` where the padding is known.
    fn encryption_by_rsa(
        &mut self,
        at: usize,
        given: &Arguments,
        class: Option<&str>,
        function: Function,
        symbol: &str,
    ) -> bool {
        let mut padding = given
            .iter()
            .find_map(|part| self.padding_given(part.clone(), true, 0));
        // `provider.Encrypt(data, fOAEP)`
        if padding.is_none()
            && class.is_some_and(|class| self.same(class, "RSACryptoServiceProvider"))
        {
            let last = given.last().map(|part| self.bare(part.clone()));
            let last = last.filter(|part| part.end == part.start + 1);
            let is = |name: &str| {
                last.as_ref().is_some_and(|part| {
                    self.word(part.start)
                        .is_some_and(|word| self.same(word.trim_start_matches('$'), name))
                })
            };
            padding = match (is("true"), is("false")) {
                (true, _) => Some("RSA-OAEP-SHA-1"),
                (_, true) => Some("RSAES-PKCS1-v1_5"),
                _ => None,
            }
            .map(|name| Said {
                name: name.to_string(),
                tokens: Vec::new(),
            });
        }
        let Some(name) = padding.as_ref().map(|padding| padding.name.clone()) else {
            return false;
        };
        self.found_in_dotnet(at, &name, Some(function), symbol, &[&padding]);
        true
    }

    /// A call of a method. `true` where it was read.
    fn call_of_dotnet(
        &mut self,
        at: usize,
        start: usize,
        owner: &str,
        name: &str,
        owners: &[&str],
    ) -> bool {
        // The declaration of a method of the same name.
        if self.is_declared(start, at, 0) {
            return false;
        }
        let owner = self.spelled(owner);
        let name = self.spelled(name);
        let given = self.arguments(at);
        let symbol = if CLASSES.contains(&owner) || self.hash_of_class(owner).is_some() {
            format!("{owner}.{name}")
        } else {
            name.to_string()
        };
        let symbol = symbol.as_str();
        // `rsa.SignData(...)`; in Visual Basic `rsa` and `RSA` are the same.
        let of_an_object = !owners.is_empty();
        // A method that the file defines itself may be another one.
        let own = self.own.contains(&self.folded(name));
        let hash_at = |place: usize| self.at_place(&given, place, "hashAlgorithm");
        match (owner, name) {
            ("Rfc2898DeriveBytes", "Pbkdf2") => self.pbkdf2_call(at, &given, symbol),
            ("KeyDerivation", "Pbkdf2") => self.pbkdf2_of_aspnet(at, &given, symbol),
            ("HKDF", "DeriveKey" | "Expand" | "Extract") => {
                let hash = self.at_place(&given, 0, "hashAlgorithmName");
                self.hash_in_dotnet(at, "HKDF", hash, Function::Keyderive, symbol);
            }
            ("SP800108HmacCounterKdf", "DeriveBytes") => {
                let hash = hash_at(1);
                self.hash_in_dotnet(at, "HMAC", hash, Function::Keyderive, symbol);
            }
            ("CryptographicOperations", "HashData" | "HashDataAsync" | "TryHashData")
            | ("IncrementalHash", "CreateHash") => {
                let hash = hash_at(0);
                self.hash_in_dotnet(at, "", hash, Function::Digest, symbol);
            }
            (
                "CryptographicOperations",
                "HmacData" | "HmacDataAsync" | "TryHmacData" | "VerifyHmac" | "VerifyHmacAsync",
            )
            | ("IncrementalHash", "CreateHMAC") => {
                let hash = hash_at(0);
                self.hash_in_dotnet(at, "HMAC", hash, Function::Tag, symbol);
            }
            // `HMAC.Create("HMACSHA256")`: the name of a class as a text.
            ("HMAC", "Create") if given.len() == 1 => {
                let part = given.first().map(|part| self.bare(part.clone()));
                let text = part.as_ref().and_then(|part| self.whole_text(part));
                let class = text.and_then(|text| text.rsplit('.').next());
                match (text, class.and_then(|class| self.hash_of_hmac(class))) {
                    (_, Some(hash)) => {
                        let name = format!("HMAC-{hash}");
                        self.found_in_dotnet(at, &name, Some(Function::Tag), symbol, &[]);
                    }
                    (None, None) => {
                        self.found_in_dotnet(at, "HMAC", Some(Function::Tag), symbol, &[]);
                        self.hash_is_open();
                    }
                    (Some(_), None) => return false,
                }
            }
            // The documentation of `X509Certificate.GetCertHashString`:
            // "Returns the SHA-1 hash value for the X.509v3 certificate".
            (_, "GetCertHash" | "GetCertHashString")
                if of_an_object && !own && given.is_empty() =>
            {
                self.add(
                    at,
                    known("SHA-1"),
                    Some(Function::Digest),
                    symbol.to_string(),
                    false,
                );
            }
            (_, "GetCertHash" | "GetCertHashString" | "TryGetCertHash") if of_an_object && !own => {
                let hash = hash_at(0);
                self.hash_in_dotnet(at, "", hash, Function::Digest, symbol);
            }
            (
                "Rfc3161TimestampRequest",
                "CreateFromData" | "CreateFromHash" | "CreateFromSignerInfo",
            ) => {
                let hash = hash_at(1).and_then(|part| self.hash_given(part, 0));
                let Some(name) = hash.as_ref().map(|hash| hash.name.clone()) else {
                    return false;
                };
                self.found_in_dotnet(at, &name, Some(Function::Digest), symbol, &[&hash]);
            }
            (_, "SealWithMac") if of_an_object && !own => {
                let hash = hash_at(1);
                let count = self
                    .at_place(&given, 2, "iterationCount")
                    .and_then(|count| self.count_given(count, 0));
                self.hash_in_dotnet(at, "HMAC", hash, Function::Tag, symbol);
                self.with_iterations(count);
            }
            ("X509SignatureGenerator", "CreateForRSA") => {
                let padding = given
                    .iter()
                    .find_map(|part| self.padding_given(part.clone(), false, 0));
                let name = padding.as_ref().map_or("RSA", |padding| &padding.name);
                let name = name.to_string();
                self.found_in_dotnet(at, &name, Some(Function::Sign), symbol, &[&padding]);
            }
            ("X509SignatureGenerator", "CreateForECDsa") => {
                self.found_in_dotnet(at, "ECDSA", Some(Function::Sign), symbol, &[]);
            }
            ("MLKem", "GenerateKey") => self.new_key(at, &given, "ML-KEM", symbol),
            ("MLDsa", "GenerateKey") => self.new_key(at, &given, "ML-DSA", symbol),
            ("SlhDsa", "GenerateKey") => self.new_key(at, &given, "SLH-DSA", symbol),
            ("CompositeMLDsa" | "CompositeMLKem", "GenerateKey") | ("CngKey", "Create") => {
                return self.constant_given(at, &given, symbol);
            }
            ("X25519DiffieHellman", "GenerateKey") => {
                self.found_in_dotnet(at, "X25519", Some(Function::Keygen), symbol, &[]);
            }
            ("ECDsa" | "ECDiffieHellman", "Create") => {
                let part = given.first().cloned();
                let curve = part.and_then(|part| self.curve_given(part, 0));
                let Some(part) = &curve else {
                    return false;
                };
                let base = if owner == "ECDsa" { "ECDSA" } else { "ECDH" };
                let name = format!("{base}-{}", part.name);
                self.found_in_dotnet(at, &name, None, symbol, &[&curve]);
            }
            ("RSA" | "DSA", "Create") => {
                self.sized_key(at, owner, &given, symbol.to_string());
            }
            // `SymmetricAlgorithm.Create("Rijndael")`, and its block behind it.
            ("SymmetricAlgorithm", "Create") if self.makes_rijndael(at) => {
                let Some(spec) = names::parse("AES") else {
                    return false;
                };
                let spec = self.settings_of_dotnet(at, spec);
                self.add(at, spec, None, symbol.to_string(), false);
            }
            ("Kmac128" | "KmacXof128", "HashData" | "HashDataAsync") => {
                self.found_in_dotnet(at, "KMAC128", Some(Function::Tag), symbol, &[]);
            }
            ("Kmac256" | "KmacXof256", "HashData" | "HashDataAsync") => {
                self.found_in_dotnet(at, "KMAC256", Some(Function::Tag), symbol, &[]);
            }
            // `Aes.Create()`, and `HashData(data)` behind `using static
            // ...SHA256;`
            (class, "Create" | "HashData" | "HashDataAsync" | "TryHashData") => {
                let row = calls::DOTNET_CLASSES
                    .iter()
                    .find(|(known, _)| self.same(known, class));
                let Some(spec) = row.and_then(|(_, algorithm)| names::parse(algorithm)) else {
                    return false;
                };
                let is_cipher = spec.class() == Class::Symmetric;
                if !(is_cipher && given.is_empty() || owners.is_empty()) {
                    return false;
                }
                let spec = self.settings_of_dotnet(at, spec);
                let function = functions_of(&spec);
                let symbol = format!("{class}.{name}");
                self.add(at, spec, function, symbol, false);
            }
            (
                _,
                "SignData" | "SignHash" | "TrySignData" | "TrySignHash" | "VerifyData"
                | "VerifyHash",
            ) if of_an_object => {
                let function = if name.starts_with("Verify") {
                    Function::Verify
                } else {
                    Function::Sign
                };
                let class = self.class_of_object(at, start, owners);
                if self.signature(at, &given, class, function, name) {
                    return true;
                }
                // `void F(ECDsa key) { key.SignHash(hash); }`
                let signer = class.and_then(|class| self.row(SIGNERS, class));
                let Some(signer) = signer.filter(|signer| *signer != "RSA") else {
                    return false;
                };
                if !self.comes_from_outside(owners, at) {
                    return false;
                }
                self.found_in_dotnet(at, signer, Some(function), name, &[]);
            }
            (_, "Encrypt" | "Decrypt" | "TryEncrypt" | "TryDecrypt") if of_an_object => {
                let function = if name.ends_with("Encrypt") {
                    Function::Encrypt
                } else {
                    Function::Decrypt
                };
                let class = self.class_of_object(at, start, owners);
                let symbol = format!("{name} with RSA");
                return self.encryption_by_rsa(at, &given, class, function, &symbol);
            }
            (_, call) if of_an_object => {
                // `void F(Aes aes) { aes.EncryptEcb(data, padding); }`
                let Some(mode) = self.row(IN_ONE_CALL, call) else {
                    return false;
                };
                let mode = self.mode_in_one_call(mode, &given, 128);
                return self.mode_from_outside(at, owners, mode, call);
            }
            _ => return false,
        }
        true
    }

    /// The mode of a call that encrypts at once. CFB takes the size of its
    /// segment as the last argument (`EncryptCfb(data, iv, padding,
    /// feedbackSizeInBits)`), and 8 bits without it. A size that is not read
    /// leaves the mode open.
    fn mode_in_one_call(&self, mode: &str, given: &Arguments, block: u32) -> Option<Mode> {
        let mode = names::mode(mode)?;
        if mode != Mode::Cfb {
            return Some(mode);
        }
        // The size stands behind the padding, or by its name.
        let is_padding =
            |part: &Range<usize>| part.clone().any(|at| self.is_word(at, "PaddingMode"));
        let by_name = |part: &Range<usize>| {
            let at = self.next(part.start);
            self.is_word(at, "feedbackSizeInBits") && self.is_sign(at + 1, ":")
        };
        let last = given.last()?;
        if by_name(last) {
            let at = self.next(last.start);
            return Mode::cfb_with(self.count_given(at + 2..last.end, 0)?, block);
        }
        if given.len() <= 3 || is_padding(last) || self.is_word(self.next(last.start), "out") {
            return Some(Mode::Cfb8);
        }
        Mode::cfb_with(self.count_given(last.clone(), 0)?, block)
    }

    /// The mode of a cipher that is not made in this file.
    fn mode_from_outside(
        &mut self,
        at: usize,
        owners: &[&str],
        mode: Option<Mode>,
        symbol: &str,
    ) -> bool {
        let class = self
            .class_of_name(owners, at)
            .filter(|_| self.comes_from_outside(owners, at));
        let spec = class
            .and_then(|class| {
                calls::DOTNET_CLASSES
                    .iter()
                    .find(|(known, _)| self.same(known, class))
            })
            .and_then(|(_, algorithm)| names::parse(algorithm))
            .filter(|spec| spec.class() == Class::Symmetric);
        // A call that encrypts at once says that the cipher is used, also
        // where its mode stays open.
        let Some(spec) = spec.filter(|_| mode.is_some() || symbol != "Mode") else {
            return false;
        };
        self.add(at, spec.maybe_mode(mode), None, symbol.to_string(), false);
        true
    }

    /// A new key of an algorithm whose parameter set is the first argument.
    fn new_key(&mut self, at: usize, given: &Arguments, base: &str, symbol: &str) {
        if !self.constant_given(at, given, symbol) {
            self.found_in_dotnet(at, base, Some(Function::Keygen), symbol, &[]);
        }
    }

    /// The algorithm of a new key, as a constant among the arguments.
    fn constant_given(&mut self, at: usize, given: &Arguments, symbol: &str) -> bool {
        for part in given {
            let mut part = self.bare(part.clone());
            for _ in 0..MOST_DEPTH {
                let Some((parts, last)) = self.whole_name(&part) else {
                    break;
                };
                if let [name] = self.algorithms_of(&parts).as_slice() {
                    let said = Some(Said::new(name, last));
                    self.found_in_dotnet(at, name, Some(Function::Keygen), symbol, &[&said]);
                    return true;
                }
                match self.one_value(&parts, last) {
                    Some(value) => part = self.bare(value),
                    None => break,
                }
            }
        }
        false
    }

    // ---- constants

    /// The algorithms that a constant of the library stands for.
    fn algorithms_of(&self, parts: &[&str]) -> Vec<String> {
        let Some(last) = parts.last() else {
            return Vec::new();
        };
        let one = |name: &str| vec![name.to_string()];
        for (class, table) in [
            ("HashAlgorithmName", HASHES),
            ("CngAlgorithm", CNG),
            ("CompositeMLDsaAlgorithm", COMPOSITES),
            ("CompositeMLKemAlgorithm", COMPOSITE_KEMS),
            ("RSAEncryptionPadding", FOR_ENCRYPTION),
            ("RSASignaturePadding", FOR_SIGNATURES),
            ("SignedXml", OF_XML),
            ("EncryptedXml", OF_XML),
        ] {
            if self.owned_by(parts, class) {
                return self.row(table, last).map(one).unwrap_or_default();
            }
        }
        if self.owned_by(parts, "NamedCurves") {
            let curve = CURVES.iter().find(|curve| self.same(curve, last));
            return curve
                .map(|curve| vec![format!("EC-{curve}")])
                .unwrap_or_default();
        }
        if self.owned_by(parts, "Pkcs12ExportPbeParameters") {
            let names = self.row(OF_KEY_STORES, last).unwrap_or_default();
            return names.iter().map(|name| (*name).to_string()).collect();
        }
        let set = PARAMETER_SETS
            .iter()
            .find(|(class, name, _)| self.same(name, last) && self.owned_by(parts, class));
        if let Some((_, _, name)) = set {
            return one(name);
        }
        self.bouncy
            .then(|| self.parameters_of_bouncy_castle(parts, last))
            .flatten()
            .map(|name| vec![name])
            .unwrap_or_default()
    }

    /// `MLKemParameters.ml_kem_768` of Bouncy Castle,
    /// <https://github.com/bcgit/bc-csharp>, `crypto/src/crypto/parameters`.
    fn parameters_of_bouncy_castle(&self, parts: &[&str], last: &str) -> Option<String> {
        let of = |class: &str| self.owned_by(parts, class);
        let simple = (of("MLKemParameters") && last.starts_with("ml_kem_"))
            || (of("MLDsaParameters") && last.starts_with("ml_dsa_"))
            || (of("SlhDsaParameters") && last.starts_with("slh_dsa_"));
        if simple {
            // `ml_dsa_44_with_sha512` signs a hash of the message.
            let set = last.split_once("_with_").map_or(last, |(set, _)| set);
            let name = set.replace('_', "-");
            return names::parse(&name).map(|_| name);
        }
        (of("CompositeMLDsaParameters") && last.starts_with("MLDSA"))
            .then(|| last.replace('_', "-"))
    }

    /// A constant that no call took so far.
    fn constant_of_dotnet(&mut self, at: usize, start: usize, parts: &[&str]) -> bool {
        let Some(last) = parts.last() else {
            return false;
        };
        for class in ["SslProtocols", "SecurityProtocolType"] {
            if self.same(last, class) && self.version_by_number(at, start, class) {
                return true;
            }
            if self.owned_by(parts, class) {
                let named = self.is_in_an_enumeration(start)
                    || self.is_copied(start, at)
                    || self.is_taken_out(start);
                if self.is_given_in_dotnet(start, at) && !named {
                    let row = VERSIONS.iter().find(|(name, _, _)| self.same(name, last));
                    if let Some((name, _, versions)) = row {
                        self.allows_versions(at, versions, &format!("{class}.{name}"));
                    }
                }
                return true;
            }
        }
        if self.owned_by(parts, "HttpClientHandler") {
            let any = self.same(last, "DangerousAcceptAnyServerCertificateValidator");
            if any && self.is_given_in_dotnet(start, at) {
                self.nobody_checked(at, (*last).to_string());
            }
            return any;
        }
        let algorithms = self.algorithms_of(parts);
        if algorithms.is_empty() {
            return false;
        }
        if self.is_given_in_dotnet(start, at) {
            let owner = parts.len().checked_sub(2).and_then(|n| parts.get(n));
            let symbol =
                owner.map_or_else(|| (*last).to_string(), |owner| format!("{owner}.{last}"));
            for name in algorithms {
                let spec = known(name_in_xml(&name));
                let function = functions_of(&spec);
                self.made(at, spec, function, symbol.clone());
            }
        }
        true
    }

    /// `enum Kinds { Modern = SslProtocols.Tls12 }` gives names and sets
    /// nothing.
    fn is_in_an_enumeration(&mut self, start: usize) -> bool {
        if self.language == Language::Basic {
            let begin = (start.saturating_sub(400)..start).rev().find(|at| {
                ["enum", "sub", "function", "class", "module"]
                    .iter()
                    .any(|word| self.is_word(*at, word))
            });
            return begin.is_some_and(|begin| {
                self.is_word(begin, "enum")
                    && !begin
                        .checked_sub(1)
                        .is_some_and(|before| self.is_word(before, "end"))
            });
        }
        let Some(open) = self
            .bracket_around(start)
            .filter(|open| self.is_sign(*open, "{"))
        else {
            return false;
        };
        (open.saturating_sub(8)..open)
            .rev()
            .take_while(|at| self.kind(*at) == Some(Kind::Word) || self.is_sign(*at, ":"))
            .any(|at| self.is_word(at, "enum"))
    }

    /// `if ((have & SslProtocols.Tls) != 0) { shown |= SslProtocols.Tls; }`
    /// says again what is there. With `== 0` it adds something.
    fn is_copied(&self, start: usize, at: usize) -> bool {
        (start.saturating_sub(20)..start).any(|other| {
            if self.text(other) != self.text(at) || !self.is_joint_before(other) {
                return false;
            }
            let close = other + 1;
            let is_there = self.is_sign(close, ")")
                && self.is_sign(close + 1, "!")
                && self.is_sign(close + 2, "=")
                && self.text(close + 3) == "0";
            let asked = self
                .opens(close)
                .and_then(|open| open.checked_sub(1))
                .filter(|call| self.is_word(*call, "HasFlag"));
            is_there
                || asked.is_some_and(|call| {
                    !self
                        .path(call)
                        .1
                        .checked_sub(1)
                        .is_some_and(|before| self.is_sign(before, "!"))
                })
        })
    }

    /// `(SecurityProtocolType)3072`, `(SecurityProtocolType)(768 | 3072)`,
    /// `[Net.SecurityProtocolType]3072`, `CType(3072, SecurityProtocolType)`.
    fn version_by_number(&mut self, at: usize, start: usize, class: &str) -> bool {
        let Some(before) = start.checked_sub(1) else {
            return false;
        };
        let cast = (self.is_sign(before, "(") && self.is_sign(at + 1, ")"))
            || (self.is_sign(before, "[") && self.is_sign(at + 1, "]"));
        let turned = self.language == Language::Basic
            && self.is_sign(before, ",")
            && self.is_sign(at + 1, ")");
        let (place, outer) = if cast {
            (at + 2, before.checked_sub(1))
        } else if turned {
            let function = before.checked_sub(3);
            if !function.is_some_and(|function| {
                self.is_word(function, "CType") || self.is_word(function, "DirectCast")
            }) {
                return false;
            }
            (before - 1, function.and_then(|at| at.checked_sub(1)))
        } else {
            return false;
        };
        let numbers = self.numbers_at(place);
        if numbers.is_empty() {
            return false;
        }
        // Not `(protocols & (SslProtocols)768) != 0`
        let given = outer.is_some_and(|outer| {
            let sign = self.text(outer);
            let equals = outer.checked_sub(1).is_some_and(|at| {
                ["=", "!", "<", ">"]
                    .iter()
                    .any(|sign| self.is_sign(at, sign))
            });
            (sign == "=" && !equals && self.assigns(outer))
                || matches!(sign, "|" | "(" | ",")
                || ["or", "bor", "return"]
                    .iter()
                    .any(|word| self.is_word(outer, word))
        }) && !self.is_taken_out(if turned { before - 2 } else { before });
        for number in numbers.into_iter().filter(|_| given) {
            self.versions_of_number(at, number, class);
        }
        true
    }

    /// The number at a place, or those that stand in brackets there with `|`
    /// between them. None where something else stands there too.
    fn numbers_at(&self, place: usize) -> Vec<usize> {
        let inside = match self.closes(place) {
            Some(close) if self.is_sign(place, "(") && close < place + 30 => place + 1..close,
            _ => place..place + 1,
        };
        let joined = |at: usize| {
            self.is_sign(at, "|")
                || (self.is_sign(at, "-") && self.is_word(at + 1, "bor"))
                || self.is_word(at, "or")
                || self.is_word(at, "bor")
        };
        let (numbers, others): (Vec<usize>, Vec<usize>) =
            inside.partition(|at| self.kind(*at) == Some(Kind::Number));
        if others.into_iter().all(joined) {
            numbers
        } else {
            Vec::new()
        }
    }

    fn versions_of_number(&mut self, at: usize, place: usize, class: &str) {
        let bits = number(self.text(place)).unwrap_or(0);
        for (name, value, versions) in VERSIONS {
            if *name != "Default" && bits & value != 0 {
                self.allows_versions(at, versions, &format!("{class} {bits}"));
            }
        }
    }

    fn allows_versions(&mut self, at: usize, versions: &[&'static str], symbol: &str) {
        for version in versions {
            if self.allowed.len() >= super::MOST_FINDS {
                self.stopped = true;
                return;
            }
            let line = self.line(at);
            self.allowed.push(Allowed {
                line,
                version,
                symbol: symbol.to_string(),
            });
        }
    }

    /// Whether a constant stands where a value is given: in the brackets of a
    /// call, as the value of a name, behind `return`. Not one that something
    /// is compared with, a case of a `switch`, or a row of a table.
    fn is_given_in_dotnet(&self, start: usize, at: usize) -> bool {
        let after = self.next(at + 1);
        let ends = match self.kind(at + 1) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => {
                matches!(self.text(at + 1), ";" | ")" | "," | "}" | "|" | ":")
                    || (self.language == Language::PowerShell && self.is_sign(at + 1, "-"))
            }
            Some(Kind::Word) => self.is_word(at + 1, "or"),
            _ => false,
        };
        let Some(before) = self.before(start).filter(|_| ends) else {
            return false;
        };
        let previous = before.checked_sub(1);
        let was = |sign: &str| previous.is_some_and(|at| self.is_sign(at, sign));
        if self.kind(before) == Some(Kind::Word) {
            let listed = previous.is_some_and(|at| self.is_word(at, "yield"));
            return !listed
                && ["return", "or", "bor", "else"]
                    .iter()
                    .any(|word| self.is_word(before, word));
        }
        match self.text(before) {
            // `^=` turns something over: whether it is on then is not known.
            "=" => {
                !["=", "!", "<", ">", "&", "^"].iter().any(|sign| was(sign)) && self.assigns(before)
            }
            // `=> X;` gives a value, `=> X,` is a case.
            ">" => was("=") && !self.is_sign(after, ",") && !self.is_sign(after, "}"),
            "|" => !was("|"),
            "?" => true,
            ":" => !self.is_sign(after, ":"),
            "(" | "," => self.is_argument(before, at),
            _ => false,
        }
    }

    /// Whether a sign `=` gives a value. In Visual Basic it compares as well:
    /// `If a = b Then`, `Return a = b`, `x = (a = b)`.
    fn assigns(&self, sign: usize) -> bool {
        if self.language != Language::Basic {
            return true;
        }
        let compares = |at: usize| {
            [
                "if", "elseif", "return", "while", "until", "case", "when", "where", "and", "or",
                "andalso", "orelse", "xor", "not", "is", "isnot", "select", "yield",
            ]
            .iter()
            .any(|word| self.is_word(at, word))
        };
        let mut at = sign;
        // Behind a comma only the bracket around the list counts.
        let mut listed = false;
        for _ in 0..200 {
            let Some(before) = at.checked_sub(1) else {
                return true;
            };
            at = before;
            match self.kind(at) {
                Some(Kind::LineEnd) => {
                    let goes_on = at.checked_sub(1).is_some_and(|last| {
                        compares(last)
                            || self.is_word(last, "_")
                            || ["(", ",", "="].iter().any(|sign| self.is_sign(last, sign))
                    });
                    if !goes_on {
                        return true;
                    }
                }
                Some(Kind::Sign) => match self.text(at) {
                    ")" | "]" | "}" => at = self.opens(at).unwrap_or(at),
                    // `With {.Mode = ...}`, `name:=value`, `a : b = c`
                    "{" | ":" => return true,
                    "," => listed = true,
                    "." | "?" => {}
                    "(" => return false,
                    _ if listed => {}
                    _ => return false,
                },
                Some(Kind::Word) => {
                    if self.is_word(at, "then") || self.is_word(at, "else") {
                        return true;
                    }
                    if compares(at) && !listed {
                        return false;
                    }
                }
                _ if listed => {}
                _ => return false,
            }
        }
        false
    }

    /// Whether a token stands in the brackets of a call that works with it.
    fn is_argument(&self, before: usize, at: usize) -> bool {
        let open = (before.saturating_sub(300)..=before)
            .rev()
            .find(|open| self.closes(*open).is_some_and(|close| close > at));
        let Some(open) = open.filter(|open| self.is_sign(*open, "(")) else {
            return false;
        };
        !open
            .checked_sub(1)
            .and_then(|name| self.word(name))
            .is_some_and(|name| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "equals"
                        | "equal"
                        | "notequal"
                        | "areequal"
                        | "arenotequal"
                        | "same"
                        | "contains"
                        | "containskey"
                        | "trygetvalue"
                        | "hasflag"
                        | "add"
                        | "tryadd"
                        | "indexof"
                        | "remove"
                        | "nameof"
                        | "if"
                        | "while"
                        | "switch"
                        | "when"
                )
            })
    }

    // ---- settings

    /// `x.DigestMethod = "http://..."`, `ServicePointManager.SecurityProtocol
    /// = 3072`, `aes.Mode = CipherMode.ECB`. `true` where it was read.
    fn setting_of_dotnet(&mut self, at: usize, name: &str, owners: &[&str]) -> bool {
        // `=`, `+=` or `|=`, and not `==` or `=>`.
        let sign = if self.is_sign(at + 1, "+") || self.is_sign(at + 1, "|") {
            at + 2
        } else {
            at + 1
        };
        if !self.is_sign(sign, "=")
            || self.is_sign(sign + 1, "=")
            || self.is_sign(sign + 1, ">")
            || !self.assigns(sign)
        {
            return false;
        }
        let value = self.next(sign + 1);
        match self.spelled(name) {
            name @ ("DigestMethod" | "SignatureMethod" | "KeyAlgorithm") => self
                .plain_text(value)
                .is_some_and(|text| self.name_of_xml(at, text, name)),
            name @ ("ServerCertificateValidationCallback"
            | "ServerCertificateCustomValidationCallback"
            | "RemoteCertificateValidationCallback") => {
                if self.always_true(value) {
                    self.nobody_checked(at, name.to_string());
                }
                // A constant behind it is read by itself.
                true
            }
            "SecurityProtocol" => {
                let end = self.end_of_value(value);
                if self.kind(value) == Some(Kind::Number) {
                    self.versions_of_number(at, value, "SecurityProtocol");
                }
                // `'Tls12, Tls11'`
                let texts: Vec<&str> = (value..end).filter_map(|at| self.plain_text(at)).collect();
                for text in texts {
                    for word in text.split(',').take(10) {
                        let row = VERSIONS
                            .iter()
                            .find(|(name, _, _)| name.eq_ignore_ascii_case(word.trim()));
                        if let Some((name, _, versions)) = row {
                            self.allows_versions(at, versions, &format!("SecurityProtocol {name}"));
                        }
                    }
                }
                true
            }
            // The cipher comes from a caller.
            "Mode" if !owners.is_empty() => {
                let mode = self.mode_given(value..self.end_of_value(value), 0);
                self.mode_from_outside(at, owners, mode, "Mode")
            }
            _ => false,
        }
    }

    /// The name of an algorithm in signatures and encryption of XML.
    fn name_of_xml(&mut self, at: usize, text: &str, symbol: &str) -> bool {
        if !text.starts_with("http://www.w3.org/") {
            return false;
        }
        let Some(spec) = names::parse(name_in_xml(text)) else {
            return false;
        };
        let function = functions_of(&spec);
        self.add(at, spec, function, symbol.to_string(), false);
        true
    }

    /// Whether a function that checks a certificate says yes to every one:
    /// `(a, b, c, d) => true`, `delegate { return true; }`, `{ $true }`, or
    /// the name of such a function of the file.
    fn always_true(&self, from: usize) -> bool {
        let mut at = from;
        // `new RemoteCertificateValidationCallback(...)`
        if self.is_word(at, "new") {
            let open = (at..at + 12).find(|place| self.is_sign(*place, "("));
            return open.is_some_and(|open| {
                !self.is_word(open + 1, "new") && self.always_true(self.next(open + 1))
            });
        }
        while self.is_word(at, "static") || self.is_word(at, "async") {
            at += 1;
        }
        if self.is_word(at, "AddressOf") {
            at += 1;
        }
        // The name of a function.
        let named = matches!(self.text(at + 1), ";" | "," | ")" | "}")
            || matches!(self.kind(at + 1), None | Some(Kind::LineEnd));
        if named {
            return self
                .word(at)
                .is_some_and(|name| self.dotnet.answers.get(&self.folded(name)) == Some(&true));
        }
        let body = if self.is_sign(at, "{") {
            // PowerShell
            (self.language == Language::PowerShell).then_some(at)
        } else if self.is_word(at, "delegate") {
            if self.is_sign(at + 1, "(") {
                self.closes(at + 1).map(|close| close + 1)
            } else {
                Some(at + 1)
            }
        } else if self.is_word(at, "function") && self.is_sign(at + 1, "(") {
            return self
                .closes(at + 1)
                .is_some_and(|close| self.is_yes(close + 1) && self.ends_here(close + 2));
        } else {
            let arrow = match self.closes(at) {
                Some(close) if self.is_sign(at, "(") => close + 1,
                _ => at + 1,
            };
            (self.is_sign(arrow, "=") && self.is_sign(arrow + 1, ">")).then_some(arrow + 2)
        };
        body.is_some_and(|body| self.only_says_yes(body))
    }

    fn is_yes(&self, at: usize) -> bool {
        self.word(at)
            .is_some_and(|word| word.trim_start_matches('$').eq_ignore_ascii_case("true"))
    }

    fn ends_here(&self, at: usize) -> bool {
        match self.kind(at) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => matches!(self.text(at), ";" | "," | ")" | "}"),
            _ => false,
        }
    }

    /// Whether the body of a function is `true` or `{ return true; }`.
    pub(super) fn only_says_yes(&self, body: usize) -> bool {
        let body = self.next(body);
        if self.is_yes(body) {
            return self.ends_here(body + 1);
        }
        if !self.is_sign(body, "{") {
            return false;
        }
        let mut place = self.next(body + 1);
        if self.is_word(place, "return") {
            place += 1;
        } else if self.language != Language::PowerShell {
            return false;
        }
        let mut end = place + 1;
        while self.is_sign(end, ";") || self.kind(end) == Some(Kind::LineEnd) {
            end += 1;
        }
        self.is_yes(place) && self.closes(body) == Some(end)
    }

    fn nobody_checked(&mut self, at: usize, symbol: String) {
        let why = "every certificate of a server is accepted";
        self.fact(at, symbol, What::PeerNotChecked(ProtocolType::Tls, why));
    }

    // ---- ciphers

    /// The variable that takes what a call makes: `var aes = Aes.Create()`,
    /// `Dim aes As New AesManaged()`.
    fn variable_of(&self, at: usize) -> Option<&'a str> {
        let mut start = self.path(at).1;
        let mut before = start.checked_sub(1)?;
        if self.is_word(before, "new") || self.is_word(before, "New-Object") {
            start = before;
            before = start.checked_sub(1)?;
            if self.language == Language::Basic && self.is_word(before, "As") {
                return self.word(before.checked_sub(1)?);
            }
        }
        // `(RijndaelManaged)Rijndael.Create()`
        if let Some(open) = self.opens(before).filter(|open| self.is_sign(*open, "(")) {
            before = open.checked_sub(1)?;
        }
        if !self.is_sign(before, "=") {
            return None;
        }
        let name = before.checked_sub(1)?;
        // `Dim aes As Aes = Aes.Create()`
        let name = match self.language {
            Language::Basic => self.typed_name(name).unwrap_or(name),
            _ => name,
        };
        self.word(name)
    }

    /// The places behind a call that belong to a variable: up to the end of
    /// its block, or to where the name is given another value.
    fn behind_call(&self, at: usize, variable: &str) -> Range<usize> {
        let open = at + 1;
        let from = match self.closes(open) {
            Some(close) if self.is_sign(open, "(") => close + 1,
            _ => open,
        };
        let block = self
            .declared(&[variable], at)
            .map_or(self.tokens.len(), |have| have.within.end);
        let end = block.min(from + MOST_BEHIND).max(from);
        let again = (from..end).find(|place| {
            if !self.is_word(*place, variable) {
                return false;
            }
            let before = place.checked_sub(1);
            let field = before.is_some_and(|before| self.is_sign(before, "."));
            let declared = before
                .and_then(|before| self.word(before))
                .is_some_and(|word| {
                    !matches!(
                        word.to_ascii_lowercase().as_str(),
                        "return" | "in" | "await" | "ref" | "with"
                    )
                });
            let given = self.is_sign(place + 1, "=") && !self.is_sign(place + 2, "=");
            !field && (declared || given)
        });
        from..again.unwrap_or(end)
    }

    /// The value that a property of a variable is given behind the call that
    /// makes it.
    fn set_behind(&self, at: usize, variable: &str, property: &str) -> Option<Range<usize>> {
        let place = self.behind_call(at, variable).find(|place| {
            self.is_word(*place, property)
                && self.is_sign(place.wrapping_sub(1), ".")
                && self.is_word(place.wrapping_sub(2), variable)
                && self.is_sign(place + 1, "=")
                && !self.is_sign(place + 2, "=")
                && self.assigns(place + 1)
        })?;
        Some(place + 2..self.end_of_value(place + 2))
    }

    /// The mode and the size of the key that a program gives a cipher: `new X
    /// { Mode = CipherMode.ECB }`, `x.Mode = CipherMode.ECB;`, `x.Key = key;`,
    /// `x.EncryptEcb(data, padding)`.
    pub(super) fn settings_of_dotnet(&self, at: usize, mut spec: AlgorithmSpec) -> AlgorithmSpec {
        let sized = matches!(spec.family, Family::Rsa | Family::Dsa);
        if spec.class() != Class::Symmetric && !sized {
            return spec;
        }
        let variable = self.variable_of(at);
        let open = at + 1;
        let first = match self.closes(open) {
            Some(close) if self.is_sign(open, "(") => close + 1,
            _ => open,
        };
        // The brackets with settings directly behind the call.
        let mut first = self.next(first);
        if self.language == Language::Basic && self.is_word(first, "With") {
            first += 1;
        }
        let settings = self.closes(first).filter(|_| self.is_sign(first, "{"));
        // Rijndael takes blocks that AES does not have.
        let mut block = Some(128);
        // The size of the segment of CFB: `aes.FeedbackSize = 128`.
        let mut feedback = None;
        let mut at_once = false;
        let blocks = spec.family == Family::Aes && self.makes_rijndael(at);
        let end = match (variable, settings) {
            (Some(variable), _) => self.behind_call(at, variable).end,
            (None, Some(close)) => close,
            (None, None) => return spec,
        };
        for name in first..end {
            let of_variable = variable.is_some_and(|variable| {
                self.is_sign(name.wrapping_sub(1), ".")
                    && self.is_word(name.wrapping_sub(2), variable)
            });
            let inside = settings.is_some_and(|close| name < close);
            if !(of_variable || inside) {
                continue;
            }
            if self.is_sign(name + 1, "(") {
                let Some(word) = self.word(name).filter(|_| of_variable) else {
                    continue;
                };
                if let Some(mode) = self.row(IN_ONE_CALL, word) {
                    let block = if spec.family == Family::Aes { 128 } else { 64 };
                    if spec.mode.is_none() && !sized {
                        spec = spec.maybe_mode(self.mode_in_one_call(
                            mode,
                            &self.arguments(name),
                            block,
                        ));
                        at_once = true;
                    }
                } else if self.same(word, "CreateEncryptor") || self.same(word, "CreateDecryptor") {
                    let key = self.arguments(name).first().cloned();
                    spec = self.with_key(spec, key);
                }
                continue;
            }
            if !self.is_sign(name + 1, "=")
                || self.is_sign(name + 2, "=")
                || !self.assigns(name + 1)
            {
                continue;
            }
            let value = name + 2..self.end_of_value(name + 2);
            if self.is_word(name, "Mode") && spec.mode.is_none() && !sized {
                spec = spec.maybe_mode(self.mode_given(value, 0));
            } else if self.is_word(name, "KeySize") && spec.key_bits.is_none() {
                let sizes = if sized { 384..=16_384 } else { 40..=448 };
                let size = self
                    .count_given(value, 0)
                    .filter(|size| sizes.contains(size));
                spec = spec.maybe_bits(size);
            } else if self.is_word(name, "Key") && !sized {
                spec = self.with_key(spec, Some(value));
            } else if self.is_word(name, "FeedbackSize") {
                feedback = Some(self.count_given(value, 0));
            } else if self.is_word(name, "BlockSize") && blocks {
                block = self.count_given(value, 0);
            }
        }
        // `Aes.cs`: "FeedbackSizeValue = 8". The other ciphers begin with the
        // size of their block, and so does Rijndael.
        if spec.mode == Some(Mode::Cfb) && spec.family == Family::Aes && !at_once {
            let begins = if blocks { Some(128) } else { Some(8) };
            spec.mode = feedback
                .unwrap_or(begins)
                .and_then(|bits| Mode::cfb_with(bits, 128));
        }
        if block == Some(128) {
            spec
        } else {
            meanings::rijndael(block, spec.mode)
        }
    }

    /// The size of a key by its length, for AES.
    fn with_key(&self, spec: AlgorithmSpec, key: Option<Range<usize>>) -> AlgorithmSpec {
        if spec.key_bits.is_some() || spec.family != Family::Aes {
            return spec;
        }
        let length = key.and_then(|key| self.bytes_in(key, 0));
        let bits = length
            .and_then(|length| length.checked_mul(8))
            .filter(|bits| matches!(bits, 128 | 192 | 256));
        spec.maybe_bits(bits)
    }
}

/// A name of an algorithm in XML, as [`names::parse`] reads it.
fn name_in_xml(name: &str) -> &str {
    if name == RSA15_OF_XML {
        "RSAES-PKCS1-v1_5"
    } else {
        name
    }
}

/// Whether a text is the name of a hash function.
fn is_hash(text: &str) -> bool {
    names::parse(text).is_some_and(|spec| spec.class() == Class::Hash)
}
