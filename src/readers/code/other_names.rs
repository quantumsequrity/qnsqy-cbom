//! Another name that a program gives to a type: `typealias Old = Insecure.MD5`
//! in Swift and Kotlin, `type Old = MD5Digest` in Scala, `typedef Old =
//! MD5Digest;` in Dart, `using Old = CryptoPP::Weak::MD5;` in C++, and `let
//! hasher = Insecure.MD5.self` in Swift.
//!
//! Where the file settles what such a name stands for, the type is put in the
//! place of the name before anything else is read. A name that is declared
//! again inside the same block, or that stands for two types, is left as it
//! is.
//!
//! Sources: The Swift Programming Language, "Type Alias Declaration"; Kotlin,
//! "Type aliases"; Dart, "Typedefs"; C++, "Type alias, alias template".

use std::collections::HashMap;
use std::ops::Range;

use super::split::{Kind, Token};
use super::{Code, Language};

/// How many tokens the type behind the name may have.
const MOST_OF_A_TARGET: usize = 24;
/// How many names one file may give, and how often it may give the same one.
const MOST_NAMES: usize = 5_000;
const MOST_OF_ONE_NAME: usize = 20;
/// How many names may stand for one another.
const MOST_NESTED: usize = 4;
/// How far a type in front of `=` or the names of a closure may go.
const MOST_IN_FRONT: usize = 12;
/// How many tokens the types may add to a file.
const MOST_ADDED: usize = 500_000;

/// Words that declare the name behind them.
const DECLARE: [&str; 25] = [
    "actor",
    "associatedtype",
    "case",
    "class",
    "const",
    "enum",
    "for",
    "fun",
    "func",
    "import",
    "interface",
    "let",
    "mixin",
    "namespace",
    "object",
    "protocol",
    "struct",
    "trait",
    "type",
    "typealias",
    "typename",
    "union",
    "using",
    "val",
    "var",
];

/// Words of C++ and Dart in front of a type that is used.
const IN_FRONT_OF_A_TYPE: [&str; 20] = [
    "await",
    "case",
    "co_return",
    "co_yield",
    "const",
    "constexpr",
    "delete",
    "do",
    "else",
    "explicit",
    "final",
    "in",
    "inline",
    "late",
    "new",
    "not",
    "return",
    "static",
    "throw",
    "yield",
];

/// One such name.
struct OtherName {
    at: usize,
    /// The tokens of the type that it stands for
    target: Range<usize>,
    /// The block in which it counts
    scope: Range<usize>,
    /// `let name = Type.self`: a value, which counts behind its line only
    is_value: bool,
    /// Whether the same block declares the name again
    again: bool,
}

/// The names of a file, each with every place that gives it.
type OtherNames<'a> = HashMap<&'a str, Vec<OtherName>>;

impl<'a> Code<'a> {
    /// Puts the type in the place of each other name that the file gives it.
    pub(super) fn follow_other_names(&mut self) {
        let has = |word: &[u8]| crate::parse::pem::find(self.data, word).is_some();
        let gives = match self.language {
            Language::Swift => has(b"typealias") || has(b".self"),
            Language::Java => has(b"typealias") || has(b"type "),
            Language::Dart => has(b"typedef"),
            Language::C => has(b"using ") && (has(b"cryptopp") || has(b"CryptoPP")),
            _ => false,
        };
        if !gives {
            return;
        }
        self.match_brackets();
        let blocks = self.brackets_around("{");
        let mut names = self.other_names(&blocks);
        if names.is_empty() {
            // What the file says about its names is gathered where the
            // brackets are not matched yet.
            self.other_bracket.clear();
            return;
        }
        let rounds = self.brackets_around("(");
        for at in 0..self.tokens.len() {
            let Some(all) = self.word(at).and_then(|word| names.get_mut(word)) else {
                continue;
            };
            if all.iter().any(|name| name.at == at) || self.is_member(at) {
                continue;
            }
            if self.is_declared_again(at, rounds.get(at).copied().flatten()) {
                for name in all.iter_mut().filter(|name| name.scope.contains(&at)) {
                    name.again = true;
                }
            }
        }
        let most = self.tokens.len().saturating_add(MOST_ADDED);
        let mut tokens: Vec<Token> = Vec::with_capacity(self.tokens.len());
        for at in 0..self.tokens.len() {
            match self.stands_for_a_type(&names, at).cloned() {
                Some(target) if tokens.len() < most => {
                    self.put_type(&names, target, self.line(at), (0, most), &mut tokens);
                    self.stopped |= tokens.len() >= most;
                }
                other => {
                    self.stopped |= other.is_some();
                    tokens.extend(self.tokens.get(at));
                }
            }
        }
        self.tokens = tokens;
        // The brackets are matched anew.
        self.other_bracket.clear();
    }

    /// For each token the innermost bracket of one kind that is open there.
    fn brackets_around(&self, sign: &str) -> Vec<Option<usize>> {
        let mut open: Vec<(usize, usize)> = Vec::new();
        (0..self.tokens.len())
            .map(|at| {
                while open.last().is_some_and(|(_, close)| *close <= at) {
                    open.pop();
                }
                let around = open.last().map(|(start, _)| *start);
                if self.is_sign(at, sign) {
                    if let Some(close) = self.closes(at) {
                        open.push((at, close));
                    }
                }
                around
            })
            .collect()
    }

    fn other_names(&mut self, blocks: &[Option<usize>]) -> OtherNames<'a> {
        let mut names = OtherNames::new();
        let mut count = 0;
        for at in 0..self.tokens.len() {
            let Some(keyword) = self.word(at) else {
                continue;
            };
            let is_value = match (self.language, keyword) {
                (Language::Swift | Language::Java, "typealias")
                | (Language::Java, "type")
                | (Language::Dart, "typedef")
                | (Language::C, "using") => false,
                (Language::Swift, "let" | "var") => true,
                _ => continue,
            };
            let Some(name) = self.word(at + 1) else {
                continue;
            };
            let mut sign = at + 2;
            if is_value && self.is_sign(sign, ":") {
                // `let hasher: any HashFunction.Type = Insecure.MD5.self`
                let end = sign + MOST_IN_FRONT;
                sign = (sign..end)
                    .find(|at| self.is_sign(*at, "="))
                    .unwrap_or(sign);
            }
            if !self.is_sign(sign, "=") {
                continue;
            }
            let Some(mut target) = self.type_from(sign + 1) else {
                continue;
            };
            let last = target.end - 1;
            let of_a_value = self.is_word(last, "self") && self.is_sign(last - 1, ".");
            if of_a_value != is_value {
                continue;
            }
            if is_value {
                target.end -= 2;
            }
            if target.is_empty() {
                continue;
            }
            count += 1;
            if count > MOST_NAMES {
                self.stopped = true;
                break;
            }
            let scope = match blocks.get(at).copied().flatten() {
                Some(open) => open..self.closes(open).unwrap_or(open),
                None => 0..self.tokens.len(),
            };
            let all = names.entry(name).or_default();
            // More than that are not told apart.
            if all.len() <= MOST_OF_ONE_NAME {
                all.push(OtherName {
                    at: at + 1,
                    target,
                    scope,
                    is_value,
                    again: false,
                });
            }
        }
        names.retain(|_, all| all.len() <= MOST_OF_ONE_NAME);
        names
    }

    /// The type that begins at a place and ends with its statement:
    /// `Insecure.MD5`, `HMAC<Insecure.SHA1>`, `CryptoPP::DES::Encryption`.
    fn type_from(&self, from: usize) -> Option<Range<usize>> {
        let mut from = self.next(from);
        // `::CryptoPP::DES`
        if self.language == Language::C && self.is_sign(from, ":") && self.is_sign(from + 1, ":") {
            from += 2;
        }
        let mut open = 0usize;
        let mut whole = false;
        let mut end = from;
        while end < from + MOST_OF_A_TARGET {
            match self.kind(end) {
                Some(Kind::Word) if !whole => whole = true,
                Some(Kind::Number) if !whole && open > 0 => whole = true,
                Some(Kind::Sign) => match self.text(end) {
                    "." | ":" => whole = false,
                    "," if open > 0 && whole => whole = false,
                    "<" if whole => {
                        open += 1;
                        whole = false;
                    }
                    ">" if open > 0 && whole => open -= 1,
                    _ => break,
                },
                Some(Kind::LineEnd) if !whole => {}
                _ => break,
            }
            end += 1;
        }
        if !whole || open > 0 || self.word(from).is_none() {
            return None;
        }
        let ends = if self.language == Language::C {
            self.is_sign(end, ";")
        } else {
            matches!(self.kind(end), None | Some(Kind::LineEnd))
                || self.is_sign(end, ";")
                || self.is_sign(end, "}")
                || (self.kind(end) == Some(Kind::Word) && self.line(end) != self.line(end - 1))
        };
        ends.then_some(from..end)
    }

    /// Whether a name belongs to another one: `Other.Name`, `space::Name`.
    fn is_member(&self, at: usize) -> bool {
        let Some(before) = at.checked_sub(1) else {
            return false;
        };
        let twice = |sign: &str| {
            self.is_sign(before, sign)
                && before
                    .checked_sub(1)
                    .is_some_and(|first| self.is_sign(first, sign))
        };
        self.is_sign(before, ".") && !twice(".")
            || twice(":")
            || (self.is_sign(before, ">") && before > 0 && self.is_sign(before - 1, "-"))
    }

    /// Whether a place gives the name another meaning or another value.
    fn is_declared_again(&self, at: usize, round: Option<usize>) -> bool {
        let previous = self.before(at);
        let before = previous.and_then(|before| self.word(before));
        let is_before = |sign: &str| previous.is_some_and(|before| self.is_sign(before, sign));
        let behind = self.next(at + 1);
        let is_behind = |signs: &[&str]| signs.iter().any(|sign| self.is_sign(behind, sign));
        let mut declares = DECLARE.to_vec();
        if self.language == Language::Dart || self.language == Language::C {
            // `const Name(1)`, `case Name:`
            declares.retain(|word| !matches!(*word, "case" | "const" | "for"));
        }
        if before.is_some_and(|word| declares.contains(&word)) {
            return true;
        }
        // `name = other`
        if self.is_sign(at + 1, "=") && !self.is_sign(at + 2, "=") {
            return true;
        }
        if matches!(self.language, Language::C | Language::Dart) {
            // `int Name;`, `std::vector<int> Name(4);`
            let of_a_type = before.is_some_and(|word| !IN_FRONT_OF_A_TYPE.contains(&word))
                || is_before(">")
                || is_before("*")
                || is_before("&");
            return of_a_type && is_behind(&[";", "=", ",", ")", "[", "(", "{"]);
        }
        // `<Name: HashFunction>`, `fun <Name> f()`
        let is_typed = self.is_sign(at + 1, ":") && !self.is_sign(at + 2, ":");
        let of_a_declaration = previous
            .and_then(|open| open.checked_sub(1))
            .is_some_and(|name| {
                self.is_word(name, "fun")
                    || name.checked_sub(1).is_some_and(|keyword| {
                        ["func", "class", "struct", "enum", "actor", "interface"]
                            .iter()
                            .any(|word| self.is_word(keyword, word))
                    })
            });
        if is_before("<") && (is_typed || of_a_declaration) {
            return true;
        }
        // `func f(name: Type)`, `init(with name: Type)`, `{ (name: Type) in`,
        // and not `f(name: value)`, a call.
        if is_typed {
            let Some(open) = round else {
                return is_before("{") || is_before(",");
            };
            let head = open.checked_sub(1);
            return head.is_none_or(|head| {
                self.word(head).is_none_or(|word| {
                    word == "init" && !self.is_member(head)
                        || word == "constructor"
                        || self.before(self.path(head).1).is_some_and(|word| {
                            self.is_word(word, "func") || self.is_word(word, "fun")
                        })
                })
            });
        }
        // `{ data, name in`, `{ (name, data) in`, `{ name -> ... }`
        if ["{", ",", "("].iter().any(|sign| is_before(sign)) {
            for place in at + 1..at + MOST_IN_FRONT {
                if self.is_word(place, "in")
                    || (self.is_sign(place, "-") && self.is_sign(place + 1, ">"))
                {
                    return true;
                }
                let goes_on = self.word(place).is_some()
                    || self.is_sign(place, ",")
                    || self.is_sign(place, ")");
                if !goes_on || self.line(place) != self.line(at) {
                    break;
                }
            }
        }
        false
    }

    /// The type that the name at a place stands for, where the file settles it.
    fn stands_for_a_type<'n>(
        &self,
        names: &'n OtherNames<'a>,
        at: usize,
    ) -> Option<&'n Range<usize>> {
        let all = names.get(self.word(at)?)?;
        if self.is_member(at) || (self.is_sign(at + 1, ":") && !self.is_sign(at + 2, ":")) {
            return None;
        }
        let behind = |name: &&OtherName| {
            // C++ knows a name behind its declaration only.
            !(name.is_value || self.language == Language::C) || name.at < at
        };
        let mut one: Option<&OtherName> = None;
        for name in all
            .iter()
            .filter(|name| name.scope.contains(&at))
            .filter(behind)
        {
            let same = |other: &OtherName| {
                other.target.len() == name.target.len()
                    && other
                        .target
                        .clone()
                        .zip(name.target.clone())
                        .all(|(a, b)| self.bytes(a) == self.bytes(b))
            };
            if name.again || name.at == at || one.is_some_and(|one| !same(one)) {
                return None;
            }
            one = Some(name);
        }
        // `hasher` alone is a value, `hasher.hash(...)` a call of the type.
        one.filter(|name| !name.is_value || self.is_sign(at + 1, "."))
            .map(|name| &name.target)
    }

    fn put_type(
        &self,
        names: &OtherNames<'a>,
        target: Range<usize>,
        line: u32,
        (depth, most): (usize, usize),
        tokens: &mut Vec<Token>,
    ) {
        for at in target {
            if tokens.len() >= most {
                return;
            }
            // The place in front of a name is where it stands for the type.
            let inner = self.stands_for_a_type(names, at).cloned();
            match inner.filter(|inner| depth < MOST_NESTED && !inner.contains(&at)) {
                Some(inner) => self.put_type(names, inner, line, (depth + 1, most), tokens),
                None => {
                    if let Some(token) = self.tokens.get(at) {
                        let mut token = *token;
                        token.line = line;
                        tokens.push(token);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::readers::code::tests::found;

    fn swift(body: &str) -> Vec<String> {
        found("a.swift", &format!("import CryptoKit\n{body}"))
    }

    fn kotlin(body: &str) -> Vec<String> {
        let imports = "import org.bouncycastle.crypto.digests.*\n";
        found("a.kt", &format!("{imports}{body}"))
    }

    fn cpp(body: &str) -> Vec<String> {
        found("a.cpp", &format!("#include <cryptopp/md5.h>\n{body}"))
    }

    fn check(read: fn(&str) -> Vec<String>, cases: &[(&str, &[&str])]) {
        for (body, want) in cases {
            assert_eq!(read(body), *want, "{body}");
        }
    }

    #[test]
    fn other_names_of_types_in_swift() {
        check(
            swift,
            &[
                (
                    "typealias LegacyHash = Insecure.MD5\nlet a = LegacyHash.hash(data: d)\n",
                    &["MD5@3"],
                ),
                (
                    "public typealias Mac =\n    HMAC<Insecure.SHA1>\nlet a = Mac.authenticationCode(for: d, using: k)\n",
                    &["HMAC-SHA-1@4"],
                ),
                (
                    "typealias Curve = P256; let k = Curve.Signing.PrivateKey()\n",
                    &["ECDSA-P-256@2"],
                ),
                // One name for another, and one inside the signs.
                (
                    "typealias A = Insecure.SHA1\ntypealias B = A\ntypealias M = HMAC<B>\nlet a = M(key: k)\nlet b = B.hash(data: d)\n",
                    &["HMAC-SHA-1@5", "SHA-1@6"],
                ),
                (
                    "func f() {\n  let hasher = Insecure.MD5.self\n  g(hasher: 1)\n  _ = hasher.hash(data: d)\n}\n",
                    &["MD5@5"],
                ),
                (
                    "let hasher: any HashFunction.Type = Insecure.MD5.self\n_ = hasher.hash(data: d)\n",
                    &["MD5@3"],
                ),
                // Two blocks, each with its own.
                (
                    "enum A { typealias H = Insecure.MD5\n static let x = H.hash(data: d) }\nenum B { typealias H = SHA256\n static let x = H.hash(data: d) }\n",
                    &["MD5@3", "SHA-256@5"],
                ),
                (
                    "typealias SHA256 = CryptoKit.SHA256\nlet a = SHA256.hash(data: d)\n",
                    &["SHA-256@3"],
                ),
            ],
        );
        for body in [
            "// typealias H = Insecure.MD5\nlet a = H.hash(data: d)\n",
            "let t = \"typealias H = Insecure.MD5\"\nlet a = H.hash(data: d)\n",
            "typealias H = Insecure.MD5\n",
            "typealias H = Insecure.\n",
            "typealias H =",
            "typealias H = HMAC<Insecure.SHA1",
            "typealias H = Insecure.MD5\nlet a = Other.H.hash(data: d)\n",
            // Declared again, or twice.
            "#if OLD\ntypealias H = Insecure.MD5\n#else\ntypealias H = SHA256\n#endif\nlet a = H.hash(data: d)\n",
            "typealias H = Insecure.MD5\nstruct A { struct H { }\n let a = H.hash(data: d) }\n",
            "typealias H = Insecure.MD5\nfunc f<H: HashFunction>(h: H.Type) { _ = H.hash(data: d) }\n",
            "struct Insecure { struct MD5 { } }\ntypealias H = Insecure.MD5\nlet a = H.hash(data: d)\n",
            // A value that is not the only one.
            "func f() { var h = Insecure.MD5.self\n h = g()\n _ = h.hash(data: d) }\n",
            "let h = old ? Insecure.MD5.self : SHA256.self\nlet a = h.hash(data: d)\n",
            "let h = Insecure.MD5.self\nfunc f(h: H.Type) { _ = h.hash(data: d) }\n",
            "let h = Insecure.MD5.self\nf { d, h in h.hash(data: d) }\n",
            "func f() { let h = Insecure.MD5.self }\nfunc g() { _ = h.hash(data: d) }\n",
        ] {
            let all = swift(body);
            assert!(all.is_empty(), "{body}: {all:?}");
        }
    }

    #[test]
    fn other_names_of_types_in_kotlin_scala_and_dart() {
        check(
            kotlin,
            &[
                (
                    "typealias Old = MD5Digest\nfun f() {\n val d = Old()\n}\n",
                    &["MD5@4"],
                ),
                (
                    "typealias Digest = java.security.MessageDigest\nval d = Digest.getInstance(\"SHA-1\")\n",
                    &["SHA-1@3"],
                ),
                // Without another name: Kotlin has no word `new`.
                (
                    "class A(val d: Digest = SHA1Digest()) {\n val m = HMac(MD5Digest())\n}\n",
                    &["HMAC-MD5@3", "SHA-1@2"],
                ),
            ],
        );
        for body in [
            "class Mine : MD5Digest() { }\n",
            "class MD5Digest { }\nval d = MD5Digest()\n",
            "fun MD5Digest() = 1\nval d = MD5Digest()\n",
        ] {
            let all = kotlin(body);
            assert!(all.is_empty(), "{body}: {all:?}");
        }
        for body in [
            "typealias Old = MD5Digest\nfun f(Old: () -> Int) { Old() }\n",
            "typealias Old = MD5Digest\nclass A { class Old\n val d = Old() }\n",
            "typealias Old = (Int) -> MD5Digest\nfun f() { Old() }\n",
            "/* typealias Old = MD5Digest */\nfun f() { Old() }\n",
            "typealias Old = MD5Digest\n",
        ] {
            let all = kotlin(body);
            assert!(all.is_empty(), "{body}: {all:?}");
        }
        let scala = "import org.bouncycastle.crypto.digests._\nobject A {\n type Old = MD5Digest\n val d = new Old()\n}\n";
        assert_eq!(found("A.scala", scala), ["MD5@4"]);
        let dart = "import 'package:pointycastle/export.dart';\ntypedef Old = MD5Digest;\nfinal d = Old();\nfinal e = const Old();\n";
        assert_eq!(found("a.dart", dart), ["MD5@3", "MD5@4"]);
        let dart = "import 'package:pointycastle/export.dart';\ntypedef Old = MD5Digest;\nvoid f() { int Old() { return 1; }\n Old(); }\n";
        assert!(found("a.dart", dart).is_empty());
    }

    #[test]
    fn other_names_of_types_in_cpp() {
        check(
            cpp,
            &[
                (
                    "using Old = CryptoPP::Weak::MD5;\nvoid f() {\n  Old a;\n}\n",
                    &["MD5@4"],
                ),
                (
                    "namespace n { using Enc = CryptoPP::DES::Encryption; void f() {\n const Enc a(key, 8);\n auto *b = new Enc(key); } }\n",
                    &["DES@3", "DES@4"],
                ),
                (
                    "using Old = ::CryptoPP::DES;\nvoid f() {\n Old::Encryption a(key, 8);\n}\n",
                    &["DES@4"],
                ),
            ],
        );
        for body in [
            "using Old = CryptoPP::Weak::MD5;\n",
            "using Old = CryptoPP::Weak::MD5",
            "void f() { Old a; }\nusing Old = CryptoPP::Weak::MD5;\n",
            "using Old = CryptoPP::Weak::MD5;\nvoid f() { int Old; g(Old); }\n",
            "using Old = CryptoPP::Weak::MD5;\nvoid f() { struct Old { int a; }; Old a; }\n",
            "using Old = CryptoPP::Weak::MD5;\nvoid f() { mine::Old a; }\n",
            "template <typename T> using Old = std::vector<T>;\nvoid f() { Old a; }\n",
        ] {
            let all = cpp(body);
            assert!(all.is_empty(), "{body}: {all:?}");
        }
    }

    /// A file that has the word and gives no other name is read as every other
    /// one: its constants and its imports count.
    #[test]
    fn a_file_without_another_name_keeps_its_own_names() {
        for (name, text, want) in [
            (
                "a.cpp",
                "#include <cryptopp/rsa.h>\nusing namespace CryptoPP;\nconst int BITS = 1024;\nvoid f() { RSA::PrivateKey k; k.GenerateRandomWithKeySize(rng, BITS); }\n",
                "RSA-1024@4",
            ),
            (
                "A.java",
                "// a type of its own\nclass A { static final String ALG = \"MD5\";\n Object f() { return MessageDigest.getInstance(ALG); } }\n",
                "MD5@3",
            ),
            (
                "a.kt",
                "// typealias\nconst val ALG = \"MD5\"\nval d = MessageDigest.getInstance(ALG)\n",
                "MD5@3",
            ),
            (
                "a.dart",
                "import 'package:crypto/crypto.dart';\ntypedef F = void Function();\nfinal d = md5.convert(x);\n",
                "MD5@3",
            ),
            (
                "a.swift",
                "import CryptoKit\nlet me = A.self\nlet n = kCCAlgorithmDES\nCCCrypt(0, n, 0, k, 8, nil, d, 8, o, 8, nil)\n",
                "DES-CBC@4",
            ),
        ] {
            assert_eq!(found(name, text), [want], "{text}");
        }
    }

    #[test]
    fn many_other_names_end_soon() {
        let start = std::time::Instant::now();
        let mut text = String::from("import CryptoKit\ntypealias A0 = Insecure.MD5\n");
        for n in 1..6_000 {
            text.push_str(&format!("typealias A{n} = HMAC<A{}, A{}>\n", n - 1, n - 1));
        }
        for n in 0..20_000 {
            text.push_str(&format!("let x = A{}.hash(data: d) {{\n", n % 5_000));
        }
        found("a.swift", &text);
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
    }
}
