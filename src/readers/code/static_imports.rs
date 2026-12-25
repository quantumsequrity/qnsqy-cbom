//! Members of a class that a program for the Java runtime calls without the
//! name of the class: `import static javax.crypto.Cipher.getInstance;` and
//! then `getInstance("DES")`. The name of the class is put in front of such a
//! name, as if the program had written `Cipher.getInstance("DES")`: all
//! readers of calls then see the class.
//!
//! Sources:
//!
//! * the Java Language Specification 21, sections 7.5.3 and 7.5.4 (static
//!   imports of one name and of all), and 6.4.1: a method of a class around
//!   the call hides an imported one of that name, and an import of one name
//!   hides those of all that have the same parameters
//! * Groovy, "Program structure", 2.4 to 2.6: the same with `as`
//! * Kotlin, "Packages and imports": an import takes members of a companion
//!   object too, "referenced through the enclosing class name"; "Calling Java
//!   from Kotlin": "Static members of Java classes form companion objects"
//! * Scala 3 Book, "Packaging and imports", the section on static imports

use std::cell::OnceCell;
use std::collections::{BTreeMap, HashMap};
use std::ops::Range;

use super::split::{place, Kind, Token};
use super::{Code, Language, RULES};
use crate::knowledge::names;

/// The most names in the braces of an import that are read.
const MOST_IN_BRACES: usize = 400;
/// How many tokens in front of a brace are looked at for the name of a class.
const MOST_IN_FRONT: usize = 60;

/// The most classes of which a file imports all, and the most classes that one
/// name is imported from. Beyond them nothing is said.
const MOST_CLASSES: usize = 100;
/// The most methods of one name whose places are compared with the calls. With
/// more of them the name counts as one of the file itself.
const MOST_METHODS: usize = 100;

/// The words that stand in front of a call and are no type of a declaration.
const NO_TYPE: &[&str] = &[
    "and", "as", "assert", "await", "by", "case", "do", "else", "if", "in", "is", "match", "new",
    "not", "or", "return", "then", "throw", "to", "until", "when", "while", "yield",
];

/// Calls that no table has as `Class.member`, because a reader of their own
/// looks at them.
const READ_BY_HAND: &[(&str, &[&str])] = &[
    (
        "Algorithm",
        &[
            "HMAC256", "HMAC384", "HMAC512", "RSA256", "RSA384", "RSA512", "ECDSA256", "ECDSA384",
            "ECDSA512", "none",
        ],
    ),
    ("BCrypt", &["generate"]),
    (
        "Encryptors",
        &["stronger", "delux", "standard", "text", "queryableText"],
    ),
    ("KeyStore", &["getInstance"]),
    ("KeyTemplates", &["get"]),
    ("OpenBSDBCrypt", &["generate", "checkPassword"]),
    (
        "Pbkdf2PasswordEncoder",
        &[
            "defaultsForSpringSecurity_v5_5",
            "defaultsForSpringSecurity_v5_8",
        ],
    ),
    ("SCrypt", &["generate"]),
    ("SSLContext", &["getInstance"]),
    ("Security", &["setProperty"]),
    ("System", &["setProperty"]),
];

/// A member of a class: the tokens of both in the import.
#[derive(Clone, Copy)]
struct Member {
    class: usize,
    name: usize,
    /// Whether the class can be the one of the library: `Cipher` of another
    /// package is none.
    of_library: bool,
}

/// What is asked of the imports: a name, and for a call whether it is given a
/// text and whether it is given nothing.
type Asked<'n> = (&'n str, Option<(bool, bool)>);

/// What the imports of a file say about members of classes.
#[derive(Default)]
struct Imports {
    /// By the name that the file uses
    named: HashMap<String, Vec<Member>>,
    /// The classes of which all is imported, with the first word of the import
    all: Vec<(usize, usize)>,
    /// Where the imports stand
    places: Vec<Range<usize>>,
}

impl Imports {
    fn takes_all(&mut self, class: usize, first: usize) {
        if self.all.len() < MOST_CLASSES {
            self.all.push((class, first));
        }
    }

    fn takes(&mut self, known: &str, member: Member) {
        let members = self.named.entry(known.to_string()).or_default();
        if members.len() < MOST_CLASSES {
            members.push(member);
        }
    }
}

/// Where the words of a file stand outside of its imports, read once.
struct Words<'a> {
    places: HashMap<&'a str, Vec<usize>>,
    /// For each token the brace that it stands in, one more than its place; 0
    /// for none
    braces: Vec<u32>,
    /// The braces of the classes that are built upon another one, by the name
    /// of that one. Read when it is asked for the first time
    built_upon: OnceCell<HashMap<&'a str, Vec<usize>>>,
}

impl Words<'_> {
    fn of(&self, name: &str) -> &[usize] {
        self.places.get(name).map_or(&[], Vec::as_slice)
    }

    fn brace_around(&self, at: usize) -> Option<usize> {
        let open = usize::try_from(*self.braces.get(at)?).ok()?;
        open.checked_sub(1)
    }
}

impl<'a> Code<'a> {
    /// Put the name of the class in front of members that stand without it.
    pub(super) fn name_the_classes_of_static_imports(&mut self) {
        if self.language != Language::Java {
            return;
        }
        let imports = self.static_imports();
        if imports.named.is_empty() && imports.all.is_empty() {
            return;
        }
        self.match_brackets();
        let found = self.members_without_class(&imports);
        self.other_bracket.clear();
        if found.is_empty() {
            return;
        }
        let mut tokens: Vec<Token> = Vec::with_capacity(self.tokens.len() + 2 * found.len());
        for (at, token) in self.tokens.iter().enumerate() {
            let member = found.get(&at).and_then(|member| {
                let class = self.tokens.get(member.class)?;
                let point = self.tokens.get(member.class + 1)?;
                Some((class, point, self.tokens.get(member.name)?))
            });
            let Some((class, point, name)) = member else {
                tokens.push(*token);
                continue;
            };
            // It stands in the line of the call.
            let here = |other: &Token| {
                let mut other = *other;
                other.line = token.line;
                other
            };
            tokens.push(here(class));
            tokens.push(here(point));
            // Under another name (`as box`) the call is the one of the class.
            let same = self.data.get(name.range()) == self.data.get(token.range());
            tokens.push(if same { *token } else { here(name) });
        }
        self.tokens = tokens;
    }

    /// The imports of members: with `static` in Java and Groovy, without it in
    /// Kotlin and Scala, where only a name like that of a function counts.
    fn static_imports(&self) -> Imports {
        let mut found = Imports::default();
        let mut at = 0;
        while at < self.tokens.len() {
            if !self.is_word(at, "import") || at > 0 && self.is_sign(at - 1, ".") {
                at += 1;
                continue;
            }
            let begin = at;
            let is_static = self.is_word(at + 1, "static");
            let mut first = at + 1 + usize::from(is_static);
            loop {
                at = self.static_import(first, is_static, &mut found);
                // `import a.B.c, d.E.f` of Scala
                if !self.is_sign(at, ",") {
                    break;
                }
                first = at + 1;
            }
            at = at.max(begin + 1);
            found.places.push(begin..at);
        }
        found
    }

    /// Read one import from its first word. The place behind it.
    fn static_import(&self, first: usize, is_static: bool, found: &mut Imports) -> usize {
        if self.word(first).is_none() {
            return first;
        }
        let last = self.end_of_path(first);
        let is_class = |at: usize| {
            self.word(at)
                .is_some_and(|name| name.starts_with(|c: char| c.is_uppercase()))
        };
        let of_library = |class: usize| {
            !super::jca::OF_JAVA.contains(&self.text(class))
                || first == class
                || self.is_package_of_java(first)
        };
        if self.is_sign(last + 1, ".") && self.is_sign(last + 2, "*") {
            // Without `static` it takes only the classes inside in Java, where
            // the sign `;` ends it.
            if is_class(last) && of_library(last) && (is_static || !self.is_sign(last + 3, ";")) {
                found.takes_all(last, first);
            }
            return last + 3;
        }
        // `import javax.crypto.Cipher.{getInstance => box, _}` of Scala
        if self.is_sign(last + 1, ".") && self.is_sign(last + 2, "{") {
            let mut at = last + 3;
            let end = at + MOST_IN_BRACES;
            while at < end && at < self.tokens.len() && !self.is_sign(at, "}") {
                if self.is_sign(at, "*") || self.is_word(at, "_") {
                    if is_class(last) && of_library(last) {
                        found.takes_all(last, first);
                    }
                } else if self.word(at).is_some() {
                    let (known, behind) = self.other_name(at);
                    if is_class(last) && !is_class(at) {
                        let member = Member {
                            class: last,
                            name: at,
                            of_library: of_library(last) && known != "_",
                        };
                        // `{getInstance => _}` takes all but this one.
                        let known = if known == "_" { self.text(at) } else { known };
                        found.takes(known, member);
                    }
                    at = behind;
                    continue;
                }
                at += 1;
            }
            return at + 1;
        }
        let Some(class) = last.checked_sub(2).filter(|class| *class >= first) else {
            return last + 1;
        };
        if self.is_word(last, "_") {
            if is_class(class) && of_library(class) {
                found.takes_all(class, first);
            }
            return last + 1;
        }
        let (known, behind) = self.other_name(last);
        let is_member = !is_class(last) || self.is_word(class, "MessageDigestAlgorithms");
        if is_class(class) && (is_static || is_member) {
            let member = Member {
                class,
                name: last,
                of_library: of_library(class),
            };
            found.takes(known, member);
        }
        behind
    }

    /// The name that a file gives to an imported one (`as box`, `=> box`),
    /// else its own, and the place behind it.
    fn other_name(&self, name: usize) -> (&str, usize) {
        let other = if self.is_word(name + 1, "as") {
            name + 2
        } else if self.is_sign(name + 1, "=") && self.is_sign(name + 2, ">") {
            name + 3
        } else {
            return (self.text(name), name + 1);
        };
        match self.word(other) {
            Some(word) => (word, other + 1),
            None => (self.text(name), name + 1),
        }
    }

    fn words_outside(&self, imports: &Imports) -> Words<'a> {
        let mut words = Words {
            places: HashMap::new(),
            braces: Vec::with_capacity(self.tokens.len()),
            built_upon: OnceCell::new(),
        };
        let mut around: Vec<(usize, usize)> = Vec::new();
        let mut places = imports.places.iter().peekable();
        for at in 0..self.tokens.len() {
            while around.last().is_some_and(|(_, close)| *close <= at) {
                around.pop();
            }
            let brace = around.last().map_or(0, |(open, _)| place(open + 1));
            words.braces.push(brace);
            if self.is_sign(at, "{") {
                // A brace without an end goes on to the end of the file.
                around.push((at, self.closes(at).unwrap_or(self.tokens.len())));
            }
            while places.peek().is_some_and(|place| place.end <= at) {
                places.next();
            }
            let is_import = places.peek().is_some_and(|place| place.contains(&at));
            if let Some(word) = self.word(at).filter(|_| !is_import) {
                words.places.entry(word).or_default().push(at);
            }
        }
        words
    }

    /// The names of the file that stand for a member of an imported class.
    fn members_without_class(&self, imports: &Imports) -> BTreeMap<usize, Member> {
        let mut found: BTreeMap<usize, Member> = BTreeMap::new();
        let mut hidden: HashMap<&str, Vec<Range<usize>>> = HashMap::new();
        let mut constants: HashMap<&str, bool> = HashMap::new();
        let words = self.words_outside(imports);
        let mut given: HashMap<&str, bool> = HashMap::new();
        // What a name stands for, once it was looked up, and the place at which
        // it stood then: the answer is the same wherever it stands.
        let mut known: HashMap<Asked<'_>, (Option<Member>, usize)> = HashMap::new();
        let here = |(member, first): (Option<Member>, usize), at: usize| {
            member.map(|member| Member {
                name: if member.name == first {
                    at
                } else {
                    member.name
                },
                ..member
            })
        };
        let mut all: Vec<(&str, usize)> = Vec::new();
        for (name, places) in &words.places {
            all.extend(places.iter().map(|at| (*name, *at)));
        }
        for (name, at) in all {
            let before = at.checked_sub(1);
            let behind = |sign: &str| before.is_some_and(|before| self.is_sign(before, sign));
            let of_another = behind(".")
                || behind("@")
                || (behind(":") && at > 1 && self.is_sign(at - 2, ":"))
                || before.is_some_and(|before| self.is_word(before, "new"));
            if of_another {
                continue;
            }
            if !self.is_sign(at + 1, "(") {
                let found_first = *known
                    .entry((name, None))
                    .or_insert_with(|| (self.constant_taken_in(imports, name, at), at));
                let Some(member) = here(found_first, at) else {
                    continue;
                };
                let is_label = before.is_some_and(|before| self.is_word(before, "case"));
                let is_own = *constants
                    .entry(name)
                    .or_insert_with(|| self.has_a_constant(name, &words));
                if !is_own && !is_label {
                    found.insert(at, member);
                }
                continue;
            }
            // A call that is cut off gives no answer.
            if self.closes(at + 1).is_none() {
                continue;
            }
            // `--functions` can name it as the file writes it.
            if self.custom.get(name).is_some() {
                continue;
            }
            let is_text = match self.word(at + 2) {
                Some(word) if self.has_one_word(at) => *given
                    .entry(word)
                    .or_insert_with(|| self.is_given_a_text(word, &words)),
                _ => self.kind(at + 2) == Some(Kind::Text) && self.has_one_word(at),
            };
            let is_empty = self.is_sign(at + 2, ")");
            let found_first = *known
                .entry((name, Some((is_text, is_empty))))
                .or_insert_with(|| (self.function_taken_in(imports, name, at, is_text), at));
            let Some(member) = here(found_first, at) else {
                continue;
            };
            let hidden = hidden
                .entry(name)
                .or_insert_with(|| self.where_hidden(name, &words));
            if !hidden.iter().any(|place| place.contains(&at)) {
                found.insert(at, member);
            }
        }
        found
    }

    /// The class of a function that is called without one. `None` where the
    /// file does not settle which class it is.
    fn function_taken_in(
        &self,
        imports: &Imports,
        name: &str,
        at: usize,
        given: bool,
    ) -> Option<Member> {
        // An import of one name hides those of all with the same parameters.
        // `Calendar.getInstance` takes no text, so a call with one is the
        // `getInstance` of another class.
        let named = imports.named.get(name).filter(|members| {
            !given
                || !members
                    .iter()
                    .all(|member| self.takes_no_text(member) && self.is_word(member.name, name))
        });
        if let Some(members) = named {
            let mut each: Vec<Member> = Vec::new();
            for member in members {
                let is_there = each.iter().any(|other| {
                    self.text(other.class) == self.text(member.class)
                        && self.text(other.name) == self.text(member.name)
                        && other.of_library == member.of_library
                });
                if !is_there {
                    each.push(*member);
                }
            }
            if let [only] = each.as_slice() {
                return Some(*only).filter(|member| member.of_library);
            }
            // `getInstance` of `Calendar` and of `MessageDigest`: the
            // parameters decide, and only a text is sure to be a name.
            each.retain(|member| {
                member.of_library && is_read(self.text(member.class), self.text(member.name))
            });
            return match each.as_slice() {
                [only] if given => Some(*only),
                _ => None,
            };
        }
        let mut classes: Vec<usize> = Vec::new();
        for (class, _) in &imports.all {
            let is_there = classes
                .iter()
                .any(|other| self.text(*other) == self.text(*class));
            if !is_there && is_read(self.text(*class), name) {
                classes.push(*class);
            }
        }
        let [class] = *classes.as_slice() else {
            return None;
        };
        // `Calendar` and `NumberFormat` have a `getInstance` too.
        let has_another = name == "getInstance"
            && imports.all.iter().any(|(other, first)| {
                self.text(*other) != self.text(class)
                    && self.is_word(*first, "java")
                    && ["util", "text"]
                        .iter()
                        .any(|package| self.is_word(first + 2, package))
            });
        let is_empty = self.is_sign(at + 2, ")");
        (given || !(has_another || is_empty)).then_some(Member {
            class,
            name: at,
            of_library: true,
        })
    }

    /// Whether a member is the `getInstance` of a calendar or a format, whose
    /// parameters are a place and a time zone, or none.
    fn takes_no_text(&self, member: &Member) -> bool {
        self.is_word(member.name, "getInstance")
            && matches!(
                self.text(member.class),
                "Calendar" | "NumberFormat" | "DateFormat" | "Collator"
            )
            && member
                .class
                .checked_sub(4)
                .is_some_and(|java| self.is_word(java, "java"))
    }

    /// Whether the first argument of a call is one word or one text.
    fn has_one_word(&self, at: usize) -> bool {
        self.is_sign(at + 3, ")") || self.is_sign(at + 3, ",")
    }

    /// Whether the file gives a text to a name.
    fn is_given_a_text(&self, name: &str, words: &Words<'_>) -> bool {
        let mut places = words.of(name).iter();
        places.any(|at| self.is_sign(at + 1, "=") && self.kind(at + 2) == Some(Kind::Text))
    }

    /// The class of a constant that names an algorithm by itself. Those of
    /// `NamedParameterSpec` and of Tink are read in an import of one name.
    fn constant_taken_in(&self, imports: &Imports, name: &str, at: usize) -> Option<Member> {
        if !name.starts_with(|c: char| c.is_ascii_uppercase()) {
            return None;
        }
        if let Some(members) = imports.named.get(name) {
            return match members.as_slice() {
                [only] if self.is_word(only.class, "MessageDigestAlgorithms") => Some(*only),
                _ => None,
            };
        }
        let mut classes = imports
            .all
            .iter()
            .filter(|(class, _)| names_an_algorithm(self.text(*class), name));
        let (class, _) = classes.next()?;
        if classes.next().is_some() {
            return None;
        }
        Some(Member {
            class: *class,
            name: at,
            of_library: true,
        })
    }

    /// Whether the file has a variable or a constant of this name.
    fn has_a_constant(&self, name: &str, words: &Words<'_>) -> bool {
        let has_enum = !words.of("enum").is_empty();
        words.of(name).iter().any(|at| {
            let at = *at;
            let Some(before) = at.checked_sub(1) else {
                return false;
            };
            let is = |at: usize, signs: &[&str]| signs.iter().any(|sign| self.is_sign(at, sign));
            let is_typed = self
                .word(before)
                .is_some_and(|word| !NO_TYPE.contains(&word));
            let is_set = self.is_sign(at + 1, "=") && !is(at + 2, &["=", ">"]);
            // `enum Curve { X25519, X448 }`
            let is_entry =
                has_enum && is(before, &["{", ","]) && is(at + 1, &[",", ";", "}", "(", "{"]);
            is_typed || is_set && !is(before, &["!", "<", ">"]) || is_entry
        })
    }

    /// Where a method or a function of the file hides an imported one: in its
    /// class, and in each class of the file that takes it over.
    fn where_hidden(&self, name: &str, words: &Words<'a>) -> Vec<Range<usize>> {
        let whole = 0..self.tokens.len();
        let mut hidden = Vec::new();
        let places = words.of(name).iter().copied();
        for at in places.filter(|at| self.defines_a_function(*at)) {
            if hidden.len() >= MOST_METHODS {
                return vec![whole];
            }
            let mut class = words.brace_around(at);
            // The companion of a class of Kotlin is there in the class.
            if let Some(open) = class.filter(|open| self.is_a_companion(*open)) {
                class = words.brace_around(open);
            }
            let Some(classes) = class.and_then(|open| self.with_what_is_built_upon(open, words))
            else {
                return vec![whole];
            };
            for open in classes {
                hidden.push(open..self.closes(open).unwrap_or(whole.end));
            }
        }
        hidden
    }

    /// Whether a name is defined as a function here, and not called.
    fn defines_a_function(&self, at: usize) -> bool {
        let Some(before) = at.checked_sub(1) else {
            return false;
        };
        let word = self.word(before);
        // `def md5Hex = { it }`, `fun f(md5Hex: (ByteArray) -> String)`
        if !self.is_sign(at + 1, "(") {
            let holds =
                |sign: &str, value: &str| self.is_sign(at + 1, sign) && self.is_sign(at + 2, value);
            let is_new = matches!(word, Some("val" | "var" | "def"));
            return (is_new || self.is_sign(before, "(") || self.is_sign(before, ","))
                && (holds("=", "{") || holds(":", "("))
                || is_new && holds("=", "(");
        }
        if matches!(word, Some("fun" | "def")) {
            return true;
        }
        let is_typed = match word {
            Some(word) => !NO_TYPE.contains(&word),
            // `byte[] md5(`, `List<String> f(`, `fun <T> f(`
            None => {
                self.is_sign(before, "]")
                    || self.is_sign(before, ">") && !(before > 0 && self.is_sign(before - 1, "-"))
            }
        };
        let Some(close) = self.closes(at + 1).filter(|_| is_typed) else {
            return false;
        };
        let parameters = at + 2..close;
        let is_empty = parameters.is_empty();
        // `String name`, `byte[] name`, `name: String`
        let has_types = parameters.clone().any(|at| {
            let next = self.word(at + 1).is_some() && at + 1 < close;
            next && (self.word(at).is_some_and(|word| !NO_TYPE.contains(&word))
                && !self.is_word(at + 1, "as")
                && !self.is_word(at + 1, "instanceof")
                || self.is_sign(at, "]")
                || self.is_sign(at, ">"))
        });
        if self.is_sign(close + 1, "{") || self.is_word(close + 1, "throws") {
            return is_empty || has_types;
        }
        // Without a body, in an interface or an abstract class
        self.is_sign(close + 1, ";")
            && (is_empty || has_types)
            && self.line(before) == self.line(at)
    }

    /// The words in front of a brace, back to the statement before.
    fn words_in_front(&self, open: usize) -> Range<usize> {
        let from = open.saturating_sub(MOST_IN_FRONT);
        let begin = (from..open)
            .rev()
            .find(|at| [";", "{", "}"].iter().any(|sign| self.is_sign(*at, sign)))
            .map_or(from, |at| at + 1);
        begin..open
    }

    fn is_a_companion(&self, open: usize) -> bool {
        self.words_in_front(open)
            .any(|at| self.is_word(at, "companion") && self.is_word(at + 1, "object"))
    }

    /// The name of the class with this brace: the last one in front of it.
    fn name_of_the_class(&self, open: usize) -> Option<&'a str> {
        self.words_in_front(open).rev().find_map(|at| {
            matches!(
                self.word(at),
                Some("class" | "interface" | "trait" | "enum" | "record")
            )
            .then(|| self.word(at + 1))
            .flatten()
        })
    }

    /// The brace of a class, and those of the classes of the file that take
    /// over what it has, one from the other. `None` when there are too many.
    fn with_what_is_built_upon(&self, open: usize, words: &Words<'a>) -> Option<Vec<usize>> {
        let all = words.built_upon.get_or_init(|| self.classes_built_upon());
        let mut classes = vec![open];
        let mut next = 0;
        while let Some(open) = classes.get(next).copied() {
            next += 1;
            let built = self.name_of_the_class(open).and_then(|name| all.get(name));
            for body in built.into_iter().flatten() {
                if classes.contains(body) {
                    continue;
                }
                if classes.len() >= MOST_METHODS {
                    return None;
                }
                classes.push(*body);
            }
        }
        Some(classes)
    }

    /// The braces of the classes that are built upon another one, by the name
    /// of that one. Every token is looked at once, from the last to the first.
    fn classes_built_upon(&self) -> HashMap<&'a str, Vec<usize>> {
        let mut found: HashMap<&'a str, Vec<usize>> = HashMap::new();
        // For each token the next brace that opens, one more than its place,
        // with what stands in round brackets before it left out. 0 where the
        // statement ends first.
        let mut braces: Vec<u32> = vec![0; self.tokens.len()];
        for at in (0..self.tokens.len()).rev() {
            let behind = |at: usize| braces.get(at).copied().unwrap_or(0);
            let brace = if self.is_sign(at, "{") {
                place(at + 1)
            } else if self.is_sign(at, "(") {
                self.closes(at).map_or(0, |close| behind(close + 1))
            } else if [";", "}", ")"].iter().any(|sign| self.is_sign(at, sign))
                // A class of Kotlin or Scala may have no body: then something
                // else begins here.
                || matches!(
                    self.word(at),
                    Some("class" | "object" | "interface" | "trait" | "fun" | "def" | "val" | "var")
                )
            {
                0
            } else {
                behind(at + 1)
            };
            let after = behind(at + 1);
            if let Some(slot) = braces.get_mut(at) {
                *slot = brace;
            }
            let Some(name) = self.word(at) else {
                continue;
            };
            let body = match self.start_of(at).checked_sub(1) {
                Some(new) if self.is_word(new, "new") => self.own_body(at + 1),
                Some(before) if self.names_the_base_of_a_class(before) => {
                    usize::try_from(after).ok().and_then(|at| at.checked_sub(1))
                }
                _ => None,
            };
            if let Some(body) = body {
                let bodies = found.entry(name).or_default();
                if bodies.last() != Some(&body) {
                    bodies.push(body);
                }
            }
        }
        found
    }

    /// Where a name with the names in front of it begins (`Outer.In`).
    fn start_of(&self, at: usize) -> usize {
        let mut start = at;
        for _ in 0..MOST_IN_FRONT / 2 {
            match start.checked_sub(2) {
                Some(before) if self.is_sign(before + 1, ".") && self.word(before).is_some() => {
                    start = before;
                }
                _ => break,
            }
        }
        start
    }

    /// The brace of the class that `new In() { ... }` makes, `new In { ... }`
    /// in Scala. `new In()` makes an object alone, and the braces behind
    /// `new In[]` hold a list.
    fn own_body(&self, from: usize) -> Option<usize> {
        let mut at = from;
        for _ in 0..MOST_IN_FRONT {
            if self.is_sign(at, "{") {
                return Some(at);
            }
            if self.is_sign(at, "(") {
                return self
                    .closes(at)
                    .map(|close| close + 1)
                    .filter(|open| self.is_sign(*open, "{"));
            }
            // Types may stand between: `new In<String>() {`
            at = if self.is_sign(at, "[") {
                self.closes(at).filter(|close| *close > at + 1)? + 1
            } else if self.word(at).is_some()
                || ["<", ">", ",", ".", "?", "&"]
                    .iter()
                    .any(|sign| self.is_sign(at, sign))
            {
                at + 1
            } else {
                return None;
            };
        }
        None
    }

    /// Whether the name behind this word or sign is that of a class which
    /// another one is built upon: in the head of a class, and neither in the
    /// bound of a type (`<T extends In>`, `where T : In`) nor in the type of an
    /// answer (`fun f(): In`).
    fn names_the_base_of_a_class(&self, before: usize) -> bool {
        if !matches!(self.word(before), Some("extends" | "implements" | "with"))
            && !self.is_sign(before, ":")
            && !self.is_sign(before, ",")
        {
            return false;
        }
        let mut types = 0_usize;
        let mut at = before;
        for _ in 0..MOST_IN_FRONT {
            if self.is_sign(at, "<") {
                let Some(outside) = types.checked_sub(1) else {
                    return false;
                };
                types = outside;
            } else if self.is_sign(at, ">") {
                let is_arrow = at
                    .checked_sub(1)
                    .is_some_and(|line| self.is_sign(line, "-") || self.is_sign(line, "="));
                types += usize::from(!is_arrow);
            } else if self.is_sign(at, ")") || self.is_sign(at, "]") {
                let Some(open) = self.opens(at) else {
                    return false;
                };
                at = open;
            } else if ["(", "[", "{", "}", ";"]
                .iter()
                .any(|sign| self.is_sign(at, sign))
            {
                return false;
            } else {
                match self.word(at) {
                    Some("class" | "object" | "interface" | "trait" | "enum" | "record") => {
                        return true;
                    }
                    Some("fun" | "def" | "val" | "var" | "where" | "permits") => return false,
                    _ => {}
                }
            }
            let Some(front) = at.checked_sub(1) else {
                return false;
            };
            at = front;
        }
        // A head as long as this is taken for one: the own method counts.
        true
    }
}

/// Whether this tool reads the calls of a member of a class.
fn is_read(class: &str, member: &str) -> bool {
    READ_BY_HAND
        .iter()
        .any(|(known, members)| *known == class && members.contains(&member))
        || RULES
            .get(&Language::Java)
            .is_some_and(|rules| rules.contains_key(&format!("{class}.{member}")))
}

/// Whether a constant of a class names an algorithm by itself.
fn names_an_algorithm(class: &str, constant: &str) -> bool {
    match class {
        "NamedParameterSpec" | "MessageDigestAlgorithms" => {
            names::parse(&constant.replace('_', "-")).is_some()
        }
        _ => super::jca::is_template(class, constant),
    }
}
