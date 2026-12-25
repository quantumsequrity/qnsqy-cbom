//! Where a name of a program counts, and the one value that it has there.
//!
//! One name can stand for several things in one file: a constant of the file,
//! a variable of one function, the argument of another one, the field of an
//! object. This says which of them a place means, by the blocks of the
//! language and by what stands in front of the name. It is no compiler: where
//! two values are possible, or where it cannot tell which one holds, the value
//! is open.

use std::cell::{Cell, OnceCell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::ops::Range;
use std::rc::Rc;

use super::split::{place, Kind};
use super::{dotnet_names, Code, Language};

/// The places that may give one name a value. With more, it is not followed.
const MOST_BINDS: usize = 300;
/// How many brackets around a place are looked at.
const MOST_AROUND: usize = 64;
/// How many tokens the head of a function or of a type may have.
const MOST_OF_A_HEAD: usize = 160;
/// How many definitions of one name are looked at.
const MOST_ABOVE: usize = 4;
/// How many types may share their fields.
const MOST_OF_A_FAMILY: usize = 100;
/// How far back the start of a line is looked for.
const MOST_OF_A_LINE: usize = 400;

/// How many steps all the names of a file may take together. The names that
/// are asked for later are open then.
const MOST_STEPS: usize = 60_000_000;

/// Stands for no bracket.
const NONE: u32 = u32::MAX;
/// Stands for no function.
const OUTSIDE: usize = usize::MAX;

/// What a name has for a value at a place.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Held {
    /// The file says nothing of it
    NotHere,
    /// This token, and no other one
    One(usize),
    /// Something that the file does not settle
    Open,
}

/// What a place gives to a name.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Gives {
    /// A declaration without a value
    Nothing,
    One(usize),
    Open,
}

/// Whose name it is, by what stands in front of it.
#[derive(Debug, Clone, PartialEq)]
enum Of {
    /// It stands alone
    Itself,
    /// `this.name`, `Self::name`, `@name`: with the name of the type
    This(String),
    /// `object.name`, `Type::name`: with all that stands in front
    Other(String),
}

/// A place that gives a name a value or declares it.
#[derive(Debug, Clone)]
struct Bind {
    at: usize,
    of: Of,
    /// The tokens in which a name counts that is declared here
    scope: Option<Range<usize>>,
    /// The type that it is a member of
    member: Option<usize>,
    /// The module that it stands in
    module: Option<usize>,
    /// The start of the function that alone sees it (PHP, Ruby)
    only_in: Option<usize>,
    /// The scope of the declaration that it belongs to
    home: Option<Range<usize>>,
    gives: Gives,
}

/// What the block of a type holds.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Holds {
    /// Fields and methods
    Members,
    /// What stands in a module or in a namespace
    Module,
    /// The names of an enumeration of C, which count around it
    Names,
    /// A `companion object`: its names are those of the class around it
    Companion,
}

/// A type or a module that the file defines.
#[derive(Debug, Clone)]
struct Type {
    /// One without a name has a text with a blank here, which no name has
    name: String,
    within: Range<usize>,
    /// Its head, with the types above it
    head: Range<usize>,
    /// The traits and the modules that it takes in with a statement
    takes_in: Vec<usize>,
    holds: Holds,
    /// `extension Name`: it adds to a type that may be one of a library
    adds: bool,
    /// The one around it
    around: Option<usize>,
}

/// The places that give one name a value.
struct Binds {
    all: Vec<Bind>,
    /// The types that declare a field of this name
    fields: BTreeSet<String>,
    /// `#define` gives the name a meaning as well
    is_macro: bool,
}

/// The types and the modules of a file, in its order.
struct Types {
    all: Vec<Type>,
    by_name: HashMap<String, Vec<usize>>,
    /// Those that have a name in their head: they may build on it
    below: HashMap<String, Vec<usize>>,
}

/// The names of the types that share their fields with one. `None` where they
/// are too many.
type Family = Option<Rc<BTreeSet<String>>>;

/// The block that a declaration counts in.
struct Block {
    scope: Range<usize>,
    member: Option<usize>,
    module: Option<usize>,
}

/// What is gathered of a file when it is first asked for.
#[derive(Default)]
pub(super) struct Scopes {
    /// For each token the innermost bracket that is open there
    brackets: OnceCell<Vec<u32>>,
    /// Where each word stands
    places: OnceCell<HashMap<String, Vec<u32>>>,
    binds: RefCell<HashMap<String, Option<Rc<Binds>>>>,
    /// How many names are being gathered at the moment, each for the one
    /// before it, and whether they were too many
    depth: Cell<usize>,
    cut: Cell<bool>,
    types: OnceCell<Types>,
    /// By the name of a type, and whether those below it count as well
    families: RefCell<HashMap<(String, bool), Family>>,
    /// The scope of the object at a place
    objects: RefCell<HashMap<usize, Option<Range<usize>>>>,
    steps: Cell<usize>,
    /// The functions, in the languages whose blocks end with a word
    functions: OnceCell<Vec<Range<usize>>>,
    /// What the functions of the file give back, by their names
    pub(super) given: RefCell<HashMap<String, Option<super::given::Given>>>,
    /// `define('NAME', 'value')`: the name, its place and the one of its value
    pub(super) by_call: Vec<(String, usize, usize)>,
    /// The values that names were followed to for the word that is looked at
    pub(super) followed: RefCell<Vec<usize>>,
}

/// Words that declare the name behind them.
const DECLARE: &[&str] = &[
    "auto", "const", "def", "final", "lateinit", "let", "local", "mut", "my", "our", "readonly",
    "static", "val", "var",
];

/// Words in front of a name that are no type.
const NO_TYPES: &[&str] = &[
    "and",
    "as",
    "assert",
    "await",
    "break",
    "by",
    "case",
    "continue",
    "default",
    "defer",
    "delete",
    "do",
    "echo",
    "else",
    "extends",
    "extern",
    "false",
    "from",
    "go",
    "goto",
    "if",
    "implements",
    "import",
    "in",
    "instanceof",
    "is",
    "new",
    "nil",
    "not",
    "null",
    "of",
    "or",
    "out",
    "package",
    "print",
    "return",
    "sizeof",
    "step",
    "super",
    "then",
    "this",
    "throw",
    "throws",
    "to",
    "true",
    "typedef",
    "typeof",
    "until",
    "using",
    "when",
    "where",
    "while",
    "yield",
];

/// Statements whose round brackets may declare a name.
const STATEMENTS: &[&str] = &[
    "catch",
    "elseif",
    "elsif",
    "for",
    "foreach",
    "if",
    "switch",
    "synchronized",
    "try",
    "until",
    "unless",
    "using",
    "when",
    "while",
    "with",
];

/// Words that begin another declaration.
const NEXT: &[&str] = &[
    "class",
    "const",
    "def",
    "enum",
    "fn",
    "fun",
    "func",
    "function",
    "import",
    "interface",
    "let",
    "object",
    "package",
    "return",
    "struct",
    "val",
    "var",
];

/// Whether a word in front of a name stands for the object or the type that
/// the code belongs to.
fn is_this(word: &str) -> bool {
    matches!(
        word,
        "this" | "self" | "Self" | "$this" | "$self" | "static" | "cls" | "__PACKAGE__" | "super"
    )
}

/// `+=`, `<<=`, `??=`, `++`, by the signs behind a name.
fn is_change(signs: &str) -> bool {
    if signs.starts_with("++") || signs.starts_with("--") {
        return true;
    }
    [
        ">>>=", "<<=", ">>=", "**=", "//=", "||=", "&&=", "??=", "+=", "-=", "*=", "/=", "%=",
        "&=", "|=", "^=", ".=", "?=",
    ]
    .iter()
    .any(|change| {
        signs
            .strip_prefix(change)
            .is_some_and(|rest| !rest.starts_with('='))
    })
}

/// The innermost of the types around a place, which stand in the order of the
/// file and know the one around them.
fn innermost(types: &[Type], at: usize) -> Option<usize> {
    let mut found = types
        .partition_point(|of_type| of_type.within.start <= at)
        .checked_sub(1);
    for _ in 0..MOST_AROUND {
        let of_type = types.get(found?)?;
        if of_type.within.contains(&at) {
            return found;
        }
        found = of_type.around;
    }
    None
}

/// `=`, and not `==`, `=>` or `=~`.
fn is_assignment(signs: &str) -> bool {
    signs
        .strip_prefix('=')
        .is_some_and(|rest| !rest.starts_with(['=', '>', '~']))
}

impl Code<'_> {
    /// Whether the names of the language are followed by their blocks here.
    fn has_blocks(&self) -> bool {
        matches!(
            self.language,
            Language::C
                | Language::Java
                | Language::Go
                | Language::Rust
                | Language::JavaScript
                | Language::Php
                | Language::Perl
                | Language::Ruby
                | Language::Swift
                | Language::Dart
                | Language::Lua
        )
    }

    /// Whether blocks end with a word and not with a bracket.
    fn ends_with_a_word(&self) -> bool {
        matches!(self.language, Language::Ruby | Language::Lua)
    }

    /// The value that the name which ends at a word has there.
    pub(super) fn held(&self, last: usize) -> Held {
        let held = self.held_there(last);
        if let (Held::One(value), true) = (held, self.keeps_constants()) {
            self.scopes.followed.borrow_mut().push(value);
        }
        held
    }

    fn held_there(&self, last: usize) -> Held {
        let name = self.name_at(last);
        let (parts, start) = self.path_of(last);
        let front = parts.split_last().map_or(&[][..], |(_, front)| front);
        if self.is_dotnet() {
            if let Some(declared) = self.declared(&parts, last) {
                let dotnet_names::Worth::One(part) = &declared.worth else {
                    return Held::Open;
                };
                let one = self.value_in_types(part.start, 0);
                return match one.filter(|(_, end)| *end == part.end) {
                    Some((value, _)) => Held::One(value),
                    None if part.len() == 1 => Held::One(part.start),
                    None => Held::Open,
                };
            }
        }
        if self.language == Language::Python {
            return self.held_in_python(&parts, start, &name);
        }
        if self.is_bound() {
            return match self.held_by_binding(last) {
                _ if !front.is_empty() => Held::NotHere,
                None => Held::NotHere,
                Some(Some(part)) if part.len() == 1 => Held::One(part.start),
                Some(_) => Held::Open,
            };
        }
        if !self.has_blocks() {
            return self.held_in_file(front, &name);
        }
        // What the file gives no value at all is not followed.
        if !self.values.contains_key(&name)
            && !self.values.contains_key(&self.folded(self.text(last)))
        {
            return Held::NotHere;
        }
        if self.scopes.steps.get() > MOST_STEPS {
            return Held::Open;
        }
        let of_an_object = self.text(last).starts_with('@');
        match front {
            [] if of_an_object => self.held_by_type(self.type_of_this(last), &name, true),
            [] => self.held_by_name(&name, last),
            // `self::NAME` of Rust is one of the module.
            [word] if self.language == Language::Rust && *word == "self" => {
                let of_the_module = self.is_sign(start + 1, ":");
                if of_the_module {
                    self.held_by_name(&name, last)
                } else {
                    self.held_by_type(self.type_of_this(last), &name, true)
                }
            }
            // `super::NAME`: the one outside the module around it.
            [word] if self.language == Language::Rust && *word == "super" => {
                let module = self.block_of_the_module(last);
                module.map_or(Held::NotHere, |module| {
                    self.held_by_name(&name, module.start.saturating_sub(1))
                })
            }
            // `self::NAME` of PHP is that of this class, whatever those below
            // it have. `static::NAME` and `$this` are not.
            ["self"] if self.language == Language::Php => {
                self.held_by_type(self.type_of_this(last), &name, false)
            }
            _ => match (self.type_in_front(front, last), self.own_type(front, start)) {
                (Some(of_type), _) => self.held_by_type(of_type, &name, true),
                (None, Some(of_type)) => self.held_by_type(&of_type, &name, false),
                (None, None) => self.held_by_object(front, start, &name),
            },
        }
    }

    /// The type of the object that `this` stands for in front of a name, or
    /// `Outer.this` of Java and `this@Outer` of Kotlin.
    fn type_in_front<'n>(&'n self, front: &[&'n str], at: usize) -> Option<&'n str> {
        match front {
            [word] if is_this(word) => Some(self.type_of_this(at)),
            [outer, "this"] if self.language == Language::Java => Some(outer),
            [word] if self.language == Language::Java => {
                word.split_once('@').map(|(_, outer)| outer)
            }
            _ => None,
        }
    }

    /// The name that a word stands for. `alg` in `$this->alg` of PHP is the
    /// property that its class declares as `$alg`, and not the constant `ALG`.
    pub(super) fn name_at(&self, at: usize) -> String {
        let name = self.folded(self.text(at));
        let is_property = self.language == Language::Php
            && !name.starts_with('$')
            && at
                .checked_sub(2)
                .is_some_and(|arrow| self.is_sign(arrow, "-") && self.is_sign(arrow + 1, ">"));
        if is_property {
            format!("${name}")
        } else {
            name
        }
    }

    /// The block of the module of Rust around a place.
    fn block_of_the_module(&self, at: usize) -> Option<Range<usize>> {
        let mut found = self.type_around(at);
        for _ in 0..MOST_AROUND {
            let of_type = self.type_of_number(found?)?;
            if of_type.holds == Holds::Module {
                return Some(of_type.within.clone());
            }
            found = of_type.around;
        }
        None
    }

    /// The same in the languages whose blocks are not followed: one value in
    /// the whole file, and only for a name of the file itself.
    fn held_in_file(&self, front: &[&str], name: &str) -> Held {
        let own = front
            .iter()
            .all(|part| is_this(part) || self.own.contains(&self.folded(part)));
        match self.values.get(name).copied() {
            Some(Some(value)) if own => Held::One(value),
            Some(None) if front.is_empty() => Held::Open,
            _ => Held::NotHere,
        }
    }

    fn held_in_python(&self, parts: &[&str], start: usize, name: &str) -> Held {
        if let Some((value, used)) = self.variable(parts, start) {
            if used == parts.len() {
                return if value.len() == 1 {
                    Held::One(value.start)
                } else {
                    Held::Open
                };
            }
            return Held::NotHere;
        }
        match self.values.get(name).copied() {
            _ if parts.len() > 1 => Held::NotHere,
            // Not one that `with f() as name:` or another scope gives a value.
            Some(Some(value)) if !self.is_a_variable(name, start) => Held::One(value),
            Some(_) => Held::Open,
            None => Held::NotHere,
        }
    }

    /// The name that ends at a word, as [`Code::path`] gives it. The arrow of
    /// Java stands in front of the body of a function and joins no names.
    fn path_of(&self, last: usize) -> (Vec<&str>, usize) {
        let (parts, start) = self.path(last);
        if self.language != Language::Java {
            return (parts, start);
        }
        let arrow = (start..last)
            .rev()
            .find(|at| self.is_sign(*at, ">") && self.is_sign(at.wrapping_sub(1), "-"));
        match arrow {
            Some(arrow) => {
                let from = self.next(arrow + 1);
                let words = (from..=last).filter(|at| self.word(*at).is_some()).count();
                let front = parts.len().saturating_sub(words);
                (parts.get(front..).unwrap_or_default().to_vec(), from)
            }
            None => (parts, start),
        }
    }

    // ---- the three ways to say a name

    /// `name`
    fn held_by_name(&self, name: &str, at: usize) -> Held {
        let Some(binds) = self.binds(name) else {
            return Held::Open;
        };
        let at = self.seen_from(name, at);
        let binds_here = &binds.all;
        let scope = self.scope_at(binds_here, at);
        if let Some(of_type) = self.heir_around(at, scope.as_ref(), &binds.fields) {
            return self.held_by_type(of_type, name, true);
        }
        if let Some(scope) = scope {
            let here = |bind: &&Bind| bind.scope.as_ref() == Some(&scope);
            let member = binds_here.iter().find(here).and_then(|bind| bind.member);
            if let Some(member) = member {
                return self.held_by_type(self.type_name(member), name, true);
            }
            // `let x = 1; let x = 2;` of Rust are two variables.
            let (mut since, mut until) = (0, usize::MAX);
            if self.language == Language::Rust {
                for bind in binds_here.iter().filter(here) {
                    if bind.at <= at {
                        since = since.max(bind.at);
                    } else {
                        until = until.min(bind.at);
                    }
                }
            }
            return self.one_of(binds_here.iter().filter(|bind| {
                bind.of == Of::Itself
                    && bind.home.as_ref() == Some(&scope)
                    && (since..until).contains(&bind.at)
            }));
        }
        // A field of a class above this one, or a method of Ruby that reads one.
        let of_type = self.type_of_this(at);
        if self.language == Language::Ruby || (!of_type.is_empty() && self.sees_members()) {
            let held = self.held_by_type(of_type, name, true);
            if held != Held::NotHere {
                return held;
            }
        }
        // A name that is declared in another file.
        let is_loose = |bind: &&Bind| bind.of == Of::Itself && bind.home.is_none();
        if binds_here.iter().any(|bind| is_loose(&bind)) {
            return self.one_of(binds_here.iter().filter(is_loose));
        }
        let elsewhere = binds_here.iter().any(|bind| match bind.of {
            Of::Itself => true,
            Of::This(_) => self.sees_members(),
            Of::Other(_) => false,
        });
        if elsewhere && !binds.is_macro {
            Held::Open
        } else {
            Held::NotHere
        }
    }

    /// The class around a place that gets a field of this name from a type that
    /// it builds on. It lies inside the scope of the declaration around it,
    /// whose name the field hides.
    fn heir_around(
        &self,
        at: usize,
        scope: Option<&Range<usize>>,
        fields: &BTreeSet<String>,
    ) -> Option<&str> {
        if fields.is_empty() || !self.sees_members() {
            return None;
        }
        let inherits = |name: &str| {
            self.spend(MOST_AROUND);
            let family = self.family_of(name, true);
            family.is_none_or(|family| fields.iter().any(|field| family.contains(field)))
        };
        let mut found = self.type_around(at);
        let mut is_in_a_class = false;
        for _ in 0..MOST_AROUND {
            let Some(of_type) = found.and_then(|n| self.type_of_number(n)) else {
                break;
            };
            let is_inside = scope.is_none_or(|scope| {
                scope.start < of_type.within.start && of_type.within.end <= scope.end
            });
            if !is_inside && of_type.holds == Holds::Module {
                break;
            }
            if !is_inside {
                return None;
            }
            if of_type.holds == Holds::Members {
                is_in_a_class = true;
                let name = self.type_name(found?);
                if inherits(name) {
                    return Some(name);
                }
            }
            found = of_type.around;
        }
        // `void A::f() {` of C++: the fields of `A` hide what stands outside
        // the function.
        let is_outside =
            scope.is_none_or(|scope| scope.start == 0 || self.is_open_of_a_module(scope.start));
        if self.language != Language::C || is_in_a_class || !is_outside {
            return None;
        }
        let name = self.type_of_this(at);
        (!name.is_empty() && inherits(name)).then_some(name)
    }

    /// `this.name`, `Type.name`, and `name` for a field of the class. The types
    /// above it have the same field, and for an object those below it too: it
    /// may be one of them.
    fn held_by_type(&self, of_type: &str, name: &str, below: bool) -> Held {
        let Some(binds) = self.binds(name) else {
            return Held::Open;
        };
        self.spend(binds.all.len());
        let Some(family) = self.family_of(of_type, below) else {
            // The field of any type may be the one.
            let is_a_field = |bind: &Bind| bind.member.is_some() || matches!(bind.of, Of::This(_));
            return if binds.all.iter().any(is_a_field) {
                Held::Open
            } else {
                Held::NotHere
            };
        };
        let is_own = |bind: &Bind| match &bind.of {
            Of::Itself => bind
                .member
                .or(bind.module)
                .is_some_and(|n| family.contains(self.type_name(n))),
            Of::This(name) => family.contains(name),
            Of::Other(front) => front.rsplit('.').next() == Some(of_type) && !of_type.is_empty(),
        };
        if !binds.all.iter().any(is_own) {
            return Held::NotHere;
        }
        // `object.name = value` of Ruby is what `@name` is then.
        let set = name
            .strip_prefix('@')
            .filter(|_| self.language == Language::Ruby)
            .map(|name| self.binds(name));
        if matches!(set, Some(None)) {
            return Held::Open;
        }
        let set = set.flatten();
        let set = set.iter().flat_map(|binds| &binds.all);
        // The field of another object, which may be one of this type, counts
        // as well.
        let of_an_object = |bind: &&Bind| match &bind.of {
            Of::Itself => false,
            Of::This(name) => family.contains(name),
            Of::Other(_) => true,
        };
        let own = binds.all.iter();
        self.one_of(
            own.filter(|bind| is_own(bind) || of_an_object(bind))
                .chain(set.filter(of_an_object)),
        )
    }

    /// `object.name`: what the same function gives to this object.
    fn held_by_object(&self, front: &[&str], start: usize, name: &str) -> Held {
        let Some(root) = front.first().filter(|root| !root.is_empty()) else {
            return Held::NotHere;
        };
        let Some(binds) = self.binds(name) else {
            return Held::Open;
        };
        self.spend(binds.all.len());
        let whole = front.join(".");
        let root = self.folded(root);
        let home = self.home_of_object(&root, start);
        let same_object = |bind: &&Bind| {
            matches!(&bind.of, Of::Other(front) if *front == whole)
                && self.home_of_object(&root, bind.at) == home
        };
        if binds.all.iter().any(|bind| same_object(&bind)) {
            self.one_of(binds.all.iter().filter(same_object))
        } else {
            Held::NotHere
        }
    }

    /// The scope of the variable that the name at a place begins with.
    fn home_of_object(&self, root: &str, at: usize) -> Option<Range<usize>> {
        if let Some(home) = self.scopes.objects.borrow().get(&at) {
            return home.clone();
        }
        let home = self
            .binds(root)
            .and_then(|binds| self.scope_at(&binds.all, at));
        self.scopes.objects.borrow_mut().insert(at, home.clone());
        home
    }

    /// The one value of several places, where they give one only.
    fn one_of<'b>(&self, binds: impl Iterator<Item = &'b Bind>) -> Held {
        let mut one: Option<usize> = None;
        for bind in binds {
            match (bind.gives, one) {
                (Gives::Nothing, _) => {}
                (Gives::Open, _) => return Held::Open,
                (Gives::One(value), None) => one = Some(value),
                (Gives::One(value), Some(have)) if self.same_value(value, have) => {}
                _ => return Held::Open,
            }
        }
        one.map_or(Held::Open, Held::One)
    }

    /// Where the value begins that a name of Go has at a place: it is declared
    /// alone and with a value, and nothing else in its block or below gives it
    /// another one. The value can be of any form.
    pub(super) fn declared_once(&self, at: usize) -> Option<usize> {
        if self.is_joint_before(at) {
            return None;
        }
        let binds = self.binds(self.word(at)?)?;
        let scope = self.scope_at(&binds.all, at)?;
        let mut here = binds
            .all
            .iter()
            .filter(|bind| bind.of == Of::Itself && bind.home.as_ref() == Some(&scope));
        let (one, None) = (here.next()?, here.next()) else {
            return None;
        };
        // `a, name := 1, 2`
        if self.is_sign(one.at.checked_sub(1)?, ",") {
            return None;
        }
        let mut place = one.at + 1;
        for _ in 0..40 {
            match self.kind(place)? {
                Kind::Word => {}
                Kind::Sign => match self.text(place) {
                    "=" => return Some(place + 1),
                    "[" => place = self.closes(place)?,
                    ":" if self.is_sign(place + 1, "=") => {}
                    "." | "*" => {}
                    _ => return None,
                },
                _ => return None,
            }
            place += 1;
        }
        None
    }

    // ---- where a name counts

    /// The scope of the innermost declaration that counts at a place.
    fn scope_at(&self, binds: &[Bind], at: usize) -> Option<Range<usize>> {
        self.spend(binds.len());
        let function = self.start_of_function(at);
        binds
            .iter()
            .filter_map(|bind| Some((bind, bind.scope.as_ref()?)))
            .filter(|(bind, scope)| {
                let is_seen = bind.member.is_none() || self.sees_members();
                // A function of PHP or Ruby does not see the variables around
                // it, only the constants.
                let of_this_function = bind.only_in.is_none_or(|only| only == function);
                let in_a_function = bind.member.is_none()
                    && bind.module.is_none()
                    && scope.start > 0
                    && self.language != Language::JavaScript;
                is_seen
                    && of_this_function
                    && scope.contains(&at)
                    && (!in_a_function || bind.at <= at)
            })
            .min_by_key(|(_, scope)| scope.len())
            .map(|(_, scope)| scope.clone())
    }

    fn spend(&self, steps: usize) {
        let spent = self.scopes.steps.get().saturating_add(steps);
        self.scopes.steps.set(spent);
    }

    /// Where the function around a place begins, in the languages in which a
    /// function sees its own variables alone.
    fn start_of_function(&self, at: usize) -> usize {
        if !matches!(self.language, Language::Php | Language::Ruby) {
            return OUTSIDE;
        }
        self.function_around(at)
            .map_or(OUTSIDE, |function| function.start)
    }

    /// Whether a plain name can be a field of the class around it.
    fn sees_members(&self) -> bool {
        matches!(
            self.language,
            Language::Java | Language::C | Language::Swift | Language::Dart
        )
    }

    /// Whether a name of PHP or Ruby is a variable, which its function alone
    /// sees.
    fn is_variable_of_a_function(&self, at: usize) -> bool {
        match self.language {
            Language::Php => self.text(at).starts_with('$'),
            Language::Ruby => self
                .text(at)
                .starts_with(|first: char| first.is_ascii_lowercase() || first == '_'),
            _ => false,
        }
    }

    /// `global $name;` and `function () use ($name) {` of PHP: the name is the
    /// one from outside.
    fn seen_from(&self, name: &str, at: usize) -> usize {
        if self.language != Language::Php || !name.starts_with('$') {
            return at;
        }
        let places = self.places_of_word(name);
        let mut at = at;
        for _ in 0..MOST_ABOVE {
            let Some(function) = self.function_around(at) else {
                return at;
            };
            let head = function.start.saturating_sub(MOST_AROUND);
            let first = places.partition_point(|place| *place < super::split::place(head));
            let from = places
                .iter()
                .skip(first)
                .filter_map(|place| usize::try_from(*place).ok())
                .take_while(|place| *place < function.end)
                .take(MOST_BINDS)
                .find_map(|place| {
                    let from = self.taken_from_outside(place)?;
                    // The brackets of `use` stand in front of the body.
                    ((from == 0) == function.contains(&place)).then_some(from)
                });
            match from {
                Some(0) => return 0,
                Some(from) if from < at => at = from,
                _ => return at,
            }
        }
        at
    }

    /// The word `use` in front of a name in its brackets, or 0 behind
    /// `global`.
    fn taken_from_outside(&self, place: usize) -> Option<usize> {
        let mut before = place;
        for _ in 0..MOST_AROUND {
            self.spend(1);
            before = before.checked_sub(1)?;
            if self.is_word(before, "global") {
                return Some(0);
            }
            if self.is_word(before, "use") && self.is_sign(before + 1, "(") {
                return Some(before);
            }
            let goes_on = self.word(before).is_some_and(|word| word.starts_with('$'))
                || [",", "(", "&"]
                    .iter()
                    .any(|sign| self.is_sign(before, sign));
            if !goes_on {
                return None;
            }
        }
        None
    }

    /// The innermost function around a place.
    fn function_around(&self, at: usize) -> Option<Range<usize>> {
        if self.ends_with_a_word() {
            let functions = self.functions_with_an_end();
            let last = functions.partition_point(|function| function.start <= at);
            return functions
                .iter()
                .take(last)
                .rev()
                .take(MOST_AROUND)
                .find(|function| function.contains(&at))
                .cloned();
        }
        let mut place = at;
        for _ in 0..MOST_AROUND {
            let open = self.open_at(place)?;
            if self.is_sign(open, "{") && self.is_body_of_function(open) {
                return Some(open..self.closes(open)?);
            }
            place = open;
        }
        None
    }

    /// Whether a bracket opens the body of a function of PHP.
    fn is_body_of_function(&self, open: usize) -> bool {
        let mut at = open;
        for _ in 0..MOST_AROUND {
            self.spend(1);
            let Some(before) = at.checked_sub(1) else {
                return false;
            };
            at = before;
            match self.kind(at) {
                Some(Kind::Sign) => match self.text(at) {
                    ")" => at = self.opens(at).unwrap_or(at),
                    ";" | "{" | "}" => return false,
                    _ => {}
                },
                Some(Kind::Word) if self.is_word(at, "function") => return true,
                Some(Kind::Word) if STATEMENTS.contains(&self.text(at)) => return false,
                Some(_) => {}
                None => return false,
            }
        }
        false
    }

    /// The bracket that is open at a place, the innermost one.
    pub(super) fn open_at(&self, at: usize) -> Option<usize> {
        let brackets = self.scopes.brackets.get_or_init(|| {
            let mut open: Vec<(usize, usize)> = Vec::new();
            let mut all = Vec::with_capacity(self.tokens.len());
            for at in 0..self.tokens.len() {
                while open.last().is_some_and(|(_, close)| *close <= at) {
                    open.pop();
                }
                all.push(open.last().map_or(NONE, |(open, _)| place(*open)));
                if let Some(close) = self.closes(at) {
                    open.push((at, close));
                }
            }
            all
        });
        brackets
            .get(at)
            .filter(|open| **open != NONE)
            .and_then(|open| usize::try_from(*open).ok())
    }

    /// Where a word stands in the file.
    pub(super) fn places_of_word(&self, name: &str) -> &[u32] {
        let places = self.scopes.places.get_or_init(|| {
            let mut all: HashMap<String, Vec<u32>> = HashMap::new();
            for at in 0..self.tokens.len() {
                let Some(word) = self.word(at) else {
                    continue;
                };
                if self.language.any_case() || self.language == Language::Php {
                    all.entry(self.name_at(at)).or_default().push(place(at));
                } else if let Some(places) = all.get_mut(word) {
                    places.push(place(at));
                } else {
                    all.insert(word.to_string(), vec![place(at)]);
                }
            }
            all
        });
        places.get(name).map_or(&[], Vec::as_slice)
    }

    /// The places that declare a name or give it a value. `None` where they
    /// are too many.
    fn binds(&self, name: &str) -> Option<Rc<Binds>> {
        if let Some(binds) = self.scopes.binds.borrow().get(name) {
            return binds.clone();
        }
        // The names of a path are asked for one after the other, and a file
        // can make them go round in a circle.
        let depth = self.scopes.depth.get();
        if depth == 0 {
            self.scopes.cut.set(false);
        }
        if depth >= MOST_ABOVE || self.scopes.steps.get() > MOST_STEPS {
            self.scopes.cut.set(true);
            return None;
        }
        self.scopes.depth.set(depth + 1);
        let binds = self.binds_of(name).filter(|_| !self.scopes.cut.get());
        self.scopes.depth.set(depth);
        let binds = binds.map(Rc::new);
        self.scopes
            .binds
            .borrow_mut()
            .insert(name.to_string(), binds.clone());
        binds
    }

    fn binds_of(&self, name: &str) -> Option<Binds> {
        let mut all: Vec<Bind> = Vec::new();
        for (known, at, value) in &self.scopes.by_call {
            if known == name {
                // `define` of PHP makes a constant of the whole program.
                let block = if self.language == Language::Php {
                    Block {
                        scope: 0..self.tokens.len(),
                        member: None,
                        module: None,
                    }
                } else {
                    self.block_around(*at)?
                };
                all.push(Bind {
                    at: *at,
                    of: Of::Itself,
                    scope: Some(block.scope),
                    member: block.member,
                    module: block.module,
                    only_in: None,
                    home: None,
                    gives: Gives::One(*value),
                });
            }
        }
        let mut is_macro = false;
        for at in self.places_of_word(name) {
            let at = usize::try_from(*at).ok()?;
            let before = at.checked_sub(1);
            if self.language == Language::C
                && before.is_some_and(|before| self.is_word(before, "define"))
            {
                is_macro = true;
                continue;
            }
            self.spend(20);
            all.extend(self.bind_at(at));
            if all.len() > MOST_BINDS {
                return None;
            }
        }
        let whole = 0..self.tokens.len();
        for bind in &mut all {
            let Some(scope) = bind.scope.as_mut() else {
                continue;
            };
            if !self.is_variable_of_a_function(bind.at) {
                continue;
            }
            // `global $name; $name = 'x';`
            if self.language == Language::Php && self.seen_from(name, bind.at) == 0 {
                *scope = whole.clone();
            }
            bind.only_in = Some(if *scope == whole {
                OUTSIDE
            } else {
                self.start_of_function(scope.start + 1)
            });
        }
        let homes: Vec<_> = all
            .iter()
            .map(|bind| match (&bind.scope, &bind.of) {
                (Some(scope), _) => Some(scope.clone()),
                (None, Of::Itself) => self.scope_at(&all, self.seen_from(name, bind.at)),
                _ => None,
            })
            .collect();
        // `name = value` in a method, for a field of its class.
        let members: Vec<_> = homes
            .iter()
            .map(|home| {
                let field = all
                    .iter()
                    .find(|bind| home.is_some() && bind.scope == *home);
                field.and_then(|bind| bind.member)
            })
            .collect();
        let declared = all.iter().filter_map(|bind| bind.member);
        let fields: BTreeSet<String> = declared.map(|n| self.type_name(n).to_string()).collect();
        for ((bind, home), member) in all.iter_mut().zip(homes).zip(members) {
            if bind.of == Of::Itself && bind.scope.is_none() && self.sees_members() {
                // A field that the class around it has from another one.
                let heir = self.heir_around(bind.at, home.as_ref(), &fields);
                // In a method, a name that nothing around it declares: a field
                // of the class that stands above it in another file.
                let of_type = match (heir, &home) {
                    (None, None) => self.type_of_this(bind.at),
                    (heir, _) => heir.unwrap_or(""),
                };
                if !of_type.is_empty() {
                    bind.of = Of::This(of_type.to_string());
                    continue;
                }
            }
            bind.member = bind.member.or(member);
            bind.home = home;
        }
        Some(Binds {
            all,
            fields,
            is_macro,
        })
    }

    // ---- types and modules

    /// The types and the modules of the file.
    fn types_of_file(&self) -> &Types {
        self.scopes.types.get_or_init(|| {
            let mut all = self.gathered_types();
            let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
            let mut around: Vec<usize> = Vec::new();
            for n in 0..all.len() {
                let start = all.get(n).map_or(0, |of_type| of_type.within.start);
                while around
                    .last()
                    .and_then(|last| all.get(*last))
                    .is_some_and(|last| last.within.end <= start)
                {
                    around.pop();
                }
                if let Some(of_type) = all.get_mut(n) {
                    of_type.around = around.last().copied();
                    if of_type.holds != Holds::Companion {
                        by_name.entry(of_type.name.clone()).or_default().push(n);
                    }
                }
                around.push(n);
            }
            for (n, names) in self.traits_of_types(&all) {
                if let Some(of_type) = all.get_mut(n) {
                    of_type.takes_in.extend(names);
                }
            }
            let mut below: HashMap<String, Vec<usize>> = HashMap::new();
            for (n, of_type) in all.iter().enumerate() {
                for word in self.words_of_head(of_type) {
                    if by_name.contains_key(word) {
                        below.entry(word.to_string()).or_default().push(n);
                    }
                }
            }
            Types {
                all,
                by_name,
                below,
            }
        })
    }

    fn type_of_number(&self, n: usize) -> Option<&Type> {
        self.types_of_file().all.get(n)
    }

    /// `use Name;` in a class of PHP, `include Name` in one of Ruby: the type
    /// that takes it in, and where the names stand.
    fn traits_of_types(&self, types: &[Type]) -> Vec<(usize, Vec<usize>)> {
        let words: &[&str] = match self.language {
            Language::Php => &["use"],
            Language::Ruby => &["include", "prepend", "extend"],
            _ => &[],
        };
        let places = words.iter().flat_map(|word| self.places_of_word(word));
        places
            .filter_map(|place| usize::try_from(*place).ok())
            .filter_map(|at| {
                let n = if self.language == Language::Php {
                    // In its block itself, and not in a function of it.
                    let open = self.open_at(at)?;
                    let known = types.binary_search_by_key(&open, |of_type| of_type.within.start);
                    known.ok()?
                } else {
                    innermost(types, at)?
                };
                if types.get(n)?.holds == Holds::Module && self.language == Language::Php {
                    return None;
                }
                let names = (at + 1..at + MOST_AROUND)
                    .take_while(|at| {
                        self.kind(*at).is_some_and(|kind| kind != Kind::LineEnd)
                            && ![";", "{", "}"].iter().any(|sign| self.is_sign(*at, sign))
                    })
                    .filter(|at| {
                        let word = self.word(*at);
                        word.is_some_and(|word| word.starts_with(|c: char| c.is_ascii_uppercase()))
                    });
                Some((n, names.collect()))
            })
            .collect()
    }

    fn gathered_types(&self) -> Vec<Type> {
        let mut all: Vec<Type> = Vec::new();
        if self.language == Language::Ruby {
            self.blocks_with_an_end(&["class", "module"], |at, end| {
                let last = self.end_of_path_behind(at);
                // `class Name < Above`
                let head = if self.is_sign(last + 1, "<") {
                    last + 2..self.end_of_path_behind(last + 1) + 1
                } else {
                    at..at
                };
                all.push(Type {
                    name: self.text(last).to_string(),
                    within: at..end,
                    head,
                    takes_in: Vec::new(),
                    holds: Holds::Module,
                    adds: false,
                    around: None,
                });
            });
            all.sort_by_key(|of_type| of_type.within.start);
        } else if self.language == Language::Perl {
            for at in 0..self.tokens.len() {
                if self.is_word(at, "package") && self.word(at + 1).is_some() {
                    let last = self.end_of_path_behind(at);
                    if let Some(before) = all.last_mut() {
                        before.within.end = before.within.end.min(at);
                    }
                    all.push(Type {
                        name: self.text(last).to_string(),
                        within: at..self.closes(last + 1).unwrap_or(self.tokens.len()),
                        head: at..at,
                        takes_in: Vec::new(),
                        holds: Holds::Module,
                        adds: false,
                        around: None,
                    });
                }
            }
        } else {
            for at in 0..self.tokens.len() {
                all.extend(self.type_at(at));
            }
            // `new A(new B() { ... }) { ... }`: the one inside begins first.
            all.sort_by_key(|of_type| of_type.within.start);
        }
        all
    }

    /// `new Name(...) {` of Java and `new Name with Other {` of Scala: a class
    /// without a name of its own.
    fn class_behind_new(&self, at: usize) -> Option<Type> {
        let mut place = self.behind_a_type(at + 1)?;
        let mut head = place;
        if self.is_sign(place, "(") {
            place = self.next(self.closes(place)? + 1);
        }
        while self.is_word(place, "with") && place < at + MOST_OF_A_HEAD {
            place = self.behind_a_type(place + 1)?;
            head = place;
        }
        Some(Type {
            name: format!("new {at}"),
            within: place..self.closes(place).filter(|_| self.is_sign(place, "{"))?,
            head: at + 1..head,
            takes_in: Vec::new(),
            holds: Holds::Members,
            adds: true,
            around: None,
        })
    }

    /// The place behind the name of a type: `a.b.Name<Other, List<X>>`.
    pub(super) fn behind_a_type(&self, first: usize) -> Option<usize> {
        let mut place = first;
        self.word(place)?;
        while self.is_sign(place + 1, ".") && self.word(place + 2).is_some() {
            place += 2;
        }
        place += 1;
        if !self.is_sign(place, "<") {
            return Some(place);
        }
        let mut depth = 0u32;
        for at in place..place + MOST_AROUND {
            if self.is_sign(at, "<") {
                depth += 1;
            } else if self.is_sign(at, ">") {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(at + 1);
                }
            } else if [";", "{", "}", "(", ")"]
                .iter()
                .any(|sign| self.is_sign(at, sign))
            {
                return None;
            }
        }
        None
    }

    /// The last word of the name behind a word: `class A::B`, `package A::B`.
    fn end_of_path_behind(&self, at: usize) -> usize {
        let mut last = at + 1;
        while self.is_sign(last + 1, ":")
            && self.is_sign(last + 2, ":")
            && self.word(last + 3).is_some()
        {
            last += 3;
        }
        last
    }

    /// The type or the module whose definition begins at a word.
    fn type_at(&self, at: usize) -> Option<Type> {
        let word = self.word(at)?;
        let mut holds = match word {
            "class" | "struct" | "interface" | "trait" | "impl" | "enum" | "object" | "record"
            | "protocol" | "extension" | "union" | "mixin" | "actor" => Holds::Members,
            "mod" | "namespace" | "module" => Holds::Module,
            "new" if self.language == Language::Java => return self.class_behind_new(at),
            _ => return None,
        };
        // `Foo.class`, `A::class`, and `-> impl Kind` of Rust.
        let before = at.checked_sub(1);
        let joined =
            before.is_some_and(|before| [".", ":"].iter().any(|sign| self.is_sign(before, sign)));
        let of_rust = word == "impl"
            && before.is_some_and(|before| {
                [">", ":", "(", ",", "&", "<", "="]
                    .iter()
                    .any(|sign| self.is_sign(before, sign))
            });
        if joined || of_rust || (word == "impl" && self.language != Language::Rust) {
            return None;
        }
        // `type conf struct {` of Go
        let mut name = (self.language == Language::Go)
            .then(|| before.and_then(|before| self.word(before)))
            .flatten()
            .unwrap_or("");
        let mut depth = 0u32;
        let mut place = at + 1;
        let mut above = None;
        while place < at + MOST_OF_A_HEAD {
            match self.kind(place)? {
                Kind::Word if depth == 0 => {
                    let word = self.text(place);
                    match word {
                        "extends" | "implements" | "with" | "where" | "permits" | "by" | "on" => {
                            above.get_or_insert(place);
                        }
                        // `impl Trait for Name`: the trait may have values too.
                        "for" if self.language == Language::Rust => {
                            above = Some(at + 1);
                            name = "";
                        }
                        "class" | "struct" if self.language == Language::C => {}
                        // `enum class Name`
                        "class" if place == at + 1 => holds = Holds::Members,
                        "class" => return None,
                        "final" | "private" | "public" | "protected" | "internal"
                        | "constructor" => {}
                        _ if NEXT.contains(&word) => return None,
                        // `object : Base() {`, `class extends Base {`
                        _ if above.is_some() && self.language != Language::Rust => {}
                        _ if name.is_empty() => {
                            name = word;
                            if self.language == Language::Rust {
                                // The last word of a path.
                                while self.is_sign(place + 1, ":")
                                    && self.is_sign(place + 2, ":")
                                    && self.word(place + 3).is_some()
                                {
                                    place += 3;
                                    name = self.text(place);
                                }
                            }
                        }
                        // `class EXPORTED Name {`; `struct a b = `, `struct a
                        // f(...)` are no definitions.
                        _ if self.language == Language::C => name = word,
                        _ => {}
                    }
                }
                Kind::Word | Kind::LineEnd => {}
                Kind::Sign => match self.text(place) {
                    "{" => {
                        let close = self.closes(place)?;
                        if word == "enum" && self.language == Language::C {
                            holds = Holds::Names;
                        }
                        if word == "object"
                            && before.is_some_and(|before| self.is_word(before, "companion"))
                        {
                            holds = Holds::Companion;
                        }
                        let has_no_name = name.is_empty() && holds != Holds::Module;
                        return Some(Type {
                            name: if has_no_name {
                                format!("{word} {at}")
                            } else {
                                name.to_string()
                            },
                            within: place..close,
                            head: above.unwrap_or(place)..place,
                            takes_in: Vec::new(),
                            holds,
                            adds: word == "extension" || has_no_name,
                            around: None,
                        });
                    }
                    "<" => depth += 1,
                    ">" if depth > 0 => depth -= 1,
                    ":" if depth == 0 => {
                        above.get_or_insert(place);
                    }
                    ":" => {}
                    "(" if self.language != Language::C => place = self.closes(place)?,
                    "," | "." | "&" | "?" | "@" | "'" | "[" | "]" | "\\" => {}
                    _ => return None,
                },
                _ => return None,
            }
            place += 1;
        }
        None
    }

    /// Whether the file defines a type or a module of this name that a place
    /// sees under this name alone.
    pub(super) fn defines_type(&self, name: &str, at: usize) -> bool {
        let types = self.types_of_file();
        let known = types.by_name.get(name).into_iter().flatten();
        known
            .take(MOST_ABOVE)
            .filter_map(|n| types.all.get(*n))
            .any(|of_type| {
                let around = of_type.around.and_then(|n| types.all.get(n));
                let is_seen = around.is_none_or(|around| {
                    around.holds == Holds::Module || around.within.contains(&at)
                });
                is_seen && !of_type.adds
            })
    }

    /// Whether the innermost type around a place is a class, and no module.
    pub(super) fn is_in_a_class(&self, at: usize) -> bool {
        self.type_around(at)
            .and_then(|n| self.type_of_number(n))
            .is_some_and(|of_type| of_type.holds == Holds::Members)
    }

    /// Whether a place stands in the body of a function, and is no member of a
    /// type that begins inside of it.
    pub(super) fn is_in_a_function(&self, at: usize) -> bool {
        let mut place = at;
        for _ in 0..MOST_AROUND {
            let Some(open) = self.open_at(place) else {
                return false;
            };
            place = open;
            if !self.is_sign(open, "{") {
                continue;
            }
            let of_type = self
                .type_around(open)
                .and_then(|n| self.type_of_number(n))
                .filter(|of_type| of_type.within.start == open);
            match of_type.map(|of_type| of_type.holds) {
                Some(Holds::Members | Holds::Companion) => return false,
                Some(Holds::Module | Holds::Names) => {}
                // `extern "C" {`
                None if self.kind(open.wrapping_sub(1)) == Some(Kind::Text) => {}
                None => return true,
            }
        }
        false
    }

    /// Whether a bracket opens a module or a namespace.
    pub(super) fn is_open_of_a_module(&self, open: usize) -> bool {
        self.type_around(open)
            .and_then(|n| self.type_of_number(n))
            .is_some_and(|of_type| of_type.holds == Holds::Module && of_type.within.start == open)
    }

    /// The innermost type around a place.
    fn type_around(&self, at: usize) -> Option<usize> {
        innermost(&self.types_of_file().all, at)
    }

    /// The name of a type. Those of a companion are of the class around it.
    fn type_name(&self, n: usize) -> &str {
        let of_type = self.type_of_number(n);
        let around = of_type
            .filter(|of_type| of_type.holds == Holds::Companion)
            .and_then(|of_type| self.type_of_number(of_type.around?));
        around.or(of_type).map_or("", |of_type| &of_type.name)
    }

    /// The type that `this` is of at a place. Empty where there is none.
    fn type_of_this(&self, at: usize) -> &str {
        if self.language == Language::Go {
            return "";
        }
        let mut found = self.type_around(at);
        for _ in 0..MOST_AROUND {
            let Some(of_type) = found.and_then(|n| self.type_of_number(n)) else {
                break;
            };
            if of_type.holds == Holds::Members || self.ends_with_a_word() {
                break;
            }
            // Not the class around a module.
            found = of_type.around.filter(|_| of_type.holds == Holds::Companion);
        }
        if let Some(n) = found {
            let is_of_another =
                self.language == Language::JavaScript && self.is_in_a_method_of_an_object(at, n);
            return if is_of_another { "" } else { self.type_name(n) };
        }
        // `void A::f() {` of C++
        if self.language != Language::C {
            return "";
        }
        let mut outermost = None;
        let mut place = at;
        for _ in 0..MOST_AROUND {
            let Some(open) = self.open_at(place) else {
                break;
            };
            if !self.is_open_of_a_module(open) {
                outermost = Some(open);
            }
            place = open;
        }
        let Some(mut head) = outermost.filter(|open| self.is_sign(*open, "{")) else {
            return "";
        };
        for _ in 0..MOST_AROUND {
            let Some(before) = head.checked_sub(1) else {
                break;
            };
            head = before;
            if [";", "}", "{"].iter().any(|sign| self.is_sign(head, sign)) {
                break;
            }
            if let Some(open) = self.opens(head).filter(|open| self.is_sign(*open, "(")) {
                // `A :: f (`
                let of_a_type = open.checked_sub(4).filter(|at| {
                    self.word(open - 1).is_some()
                        && self.is_sign(at + 1, ":")
                        && self.is_sign(at + 2, ":")
                });
                if let Some(name) = of_a_type.and_then(|at| self.word(at)) {
                    return name;
                }
                head = open;
            }
        }
        ""
    }

    /// `{ alg: 'x', f() { ... } }` and `{ f: function () { ... } }` inside a
    /// class of JavaScript: `this` is that object there.
    fn is_in_a_method_of_an_object(&self, at: usize, of_type: usize) -> bool {
        let Some(class) = self.type_of_number(of_type).map(|of| of.within.start) else {
            return false;
        };
        let mut place = at;
        for _ in 0..MOST_AROUND {
            let Some(open) = self.open_at(place).filter(|open| *open > class) else {
                return false;
            };
            place = open;
            // `name(...) {`, `name: function (...) {`
            let head = open
                .checked_sub(1)
                .filter(|_| self.is_sign(open, "{"))
                .and_then(|close| self.opens(close))
                .and_then(|open| open.checked_sub(1));
            let Some(mut word) = head.filter(|word| self.word(*word).is_some()) else {
                continue;
            };
            if STATEMENTS.contains(&self.text(word)) {
                continue;
            }
            let before = word.checked_sub(1);
            if before.is_some_and(|before| self.is_word(before, "function")) {
                word = word.saturating_sub(1);
            }
            let is_function = self.is_word(word, "function");
            let is_named = word
                .checked_sub(1)
                .is_some_and(|colon| self.is_sign(colon, ":"));
            if is_function && !is_named {
                continue;
            }
            let around = self.open_at(word);
            return around.is_some_and(|around| around != class && self.is_sign(around, "{"));
        }
        false
    }

    /// The name of a type with those that stand above it, as far as the file
    /// shows them. An object of it may be one of a type below it: with `below`
    /// those come too, and what stands above each of them.
    fn family_of(&self, of_type: &str, below: bool) -> Family {
        let key = (of_type.to_string(), below);
        if let Some(family) = self.scopes.families.borrow().get(&key) {
            return family.clone();
        }
        let own = BTreeSet::from([of_type.to_string()]);
        let own = if below {
            self.related(own, false)
        } else {
            Some(own)
        };
        let family = own.and_then(|types| self.related(types, true)).map(Rc::new);
        self.scopes
            .families
            .borrow_mut()
            .insert(key, family.clone());
        family
    }

    /// Types with all those above them, or with all those below them.
    fn related(&self, of_types: BTreeSet<String>, above: bool) -> Option<BTreeSet<String>> {
        let types = self.types_of_file();
        let mut seen = BTreeSet::new();
        let mut left: Vec<String> = of_types.into_iter().collect();
        while let Some(name) = left.pop() {
            if seen.contains(&name) {
                continue;
            }
            let next = if above {
                types.by_name.get(&name)
            } else {
                types.below.get(&name)
            };
            let next = next.map_or(&[][..], Vec::as_slice);
            self.spend(MOST_OF_A_FAMILY);
            if seen.len() + next.len() > MOST_OF_A_FAMILY {
                return None;
            }
            seen.insert(name);
            for n in next {
                if above {
                    let words = self.words_of_head(types.all.get(*n)?);
                    left.extend(words.into_iter().map(str::to_string));
                } else {
                    left.push(self.type_name(*n).to_string());
                }
            }
        }
        Some(seen)
    }

    /// The words in the head of a type behind its name, and those of what it
    /// takes in: the types above it are among them. What stands in brackets
    /// belongs to those: `Base<Other>(Another.NAME)`.
    fn words_of_head(&self, of_type: &Type) -> Vec<&str> {
        let mut words = Vec::new();
        let mut depth = 0u32;
        let mut at = of_type.head.start;
        for _ in 0..MOST_AROUND {
            if at >= of_type.head.end {
                break;
            }
            match self.kind(at) {
                Some(Kind::Word) if matches!(self.text(at), "where" | "permits") => break,
                Some(Kind::Word) if depth == 0 => words.push(self.text(at)),
                Some(Kind::Sign) => match self.text(at) {
                    "<" => depth += 1,
                    ">" => depth = depth.saturating_sub(1),
                    "(" => at = self.closes(at).unwrap_or(at),
                    _ => {}
                },
                _ => {}
            }
            at += 1;
        }
        words.extend(of_type.takes_in.iter().filter_map(|at| self.word(*at)));
        words
    }

    /// The type or the module of this file that the names in front of another
    /// one stand for.
    fn own_type(&self, front: &[&str], start: usize) -> Option<String> {
        let (last, outer) = front.split_last()?;
        let types = self.types_of_file();
        if last.is_empty() || !types.by_name.contains_key(*last) {
            return None;
        }
        // A variable of that name is an object.
        if outer.is_empty() {
            let binds = self.binds(&self.folded(last))?;
            return self
                .scope_at(&binds.all, start)
                .is_none()
                .then(|| (*last).to_string());
        }
        let is_known = |name: &str| {
            is_this(name) || matches!(name, "crate" | "") || types.by_name.contains_key(name)
        };
        // `com.example.Main.NAME`: the package of the file.
        let first = outer.first().copied().unwrap_or_default();
        let in_package = self
            .places_of_word("package")
            .iter()
            .take(MOST_ABOVE)
            .filter_map(|at| usize::try_from(*at).ok())
            .any(|at| self.is_word(at + 1, first));
        (in_package || outer.iter().all(|name| is_known(name))).then(|| (*last).to_string())
    }

    // ---- blocks that end with a word

    fn functions_with_an_end(&self) -> &[Range<usize>] {
        self.scopes.functions.get_or_init(|| {
            let mut all = Vec::new();
            if self.language == Language::Lua {
                all = self.functions_of_lua();
            } else {
                self.blocks_with_an_end(&["def"], |at, end| all.push(at..end));
            }
            all.sort_by_key(|function| function.start);
            all
        })
    }

    /// In Lua each `function`, `if` and `do` has an `end` of its own.
    fn functions_of_lua(&self) -> Vec<Range<usize>> {
        let mut open: Vec<usize> = Vec::new();
        let mut all = Vec::new();
        for at in 0..self.tokens.len() {
            match self.word(at) {
                Some("function" | "if" | "do") => open.push(at),
                Some("end") => {
                    let begin = open.pop().filter(|at| self.is_word(*at, "function"));
                    all.extend(begin.map(|begin| begin..at + 1));
                }
                _ => {}
            }
        }
        // Without an end they go on to the end of the file.
        let cut = open.into_iter().filter(|at| self.is_word(*at, "function"));
        all.extend(cut.map(|begin| begin..self.tokens.len()));
        all
    }

    /// The blocks that begin with one of the words. The `end` of a block has
    /// the column of the line in which it begins.
    fn blocks_with_an_end(&self, words: &[&str], mut found: impl FnMut(usize, usize)) {
        let mut open: Vec<(usize, usize, u32)> = Vec::new();
        for at in 0..self.tokens.len() {
            let Some(word) = self.word(at) else {
                continue;
            };
            if words.contains(&word) && !self.is_joint_before(at) {
                let (column, _) = self.place_in_line(at);
                open.push((at, column, self.line(at)));
            } else if word == "end" {
                let (column, first) = self.place_in_line(at);
                while let Some((begin, begins, line)) = open.last().copied() {
                    let same_line = line == self.line(at);
                    if !(same_line || (first && begins >= column)) {
                        break;
                    }
                    open.pop();
                    found(begin, at + 1);
                    if same_line || begins == column {
                        break;
                    }
                }
            }
        }
        for (begin, ..) in open {
            found(begin, self.tokens.len());
        }
    }

    /// The column of the first letter in the line of a token, and whether the
    /// token begins there.
    fn place_in_line(&self, at: usize) -> (usize, bool) {
        let start = self.tokens.get(at).map_or(0, super::Token::start);
        let from = start.saturating_sub(MOST_OF_A_LINE);
        let before = self.data.get(from..start).unwrap_or_default();
        let line = match before.iter().rposition(|byte| *byte == b'\n') {
            Some(end) => before.get(end + 1..).unwrap_or_default(),
            None if from == 0 => before,
            None => return (usize::MAX, false),
        };
        let column = line
            .iter()
            .take_while(|byte| matches!(byte, b' ' | b'\t'))
            .count();
        (column, column == line.len())
    }

    // ---- what a place does with a name

    /// The signs that follow a token closely, four at most.
    fn signs_from(&self, from: usize) -> String {
        let mut signs = String::new();
        for at in from..from + 4 {
            let is_one = self.kind(at) == Some(Kind::Sign)
                && self
                    .bytes(at)
                    .first()
                    .is_some_and(|sign| b"+-*/%&|^<>=!?.:~".contains(sign));
            if !is_one || (at > from && !self.follows_closely(at)) {
                break;
            }
            signs.push_str(self.text(at));
        }
        signs
    }

    /// The value that an expression is, where it is one alone.
    fn gives(&self, from: usize) -> Gives {
        self.simple_value(from).map_or(Gives::Open, Gives::One)
    }

    /// Whose name a word is.
    fn owner(&self, at: usize) -> Of {
        let (parts, start) = self.path_of(at);
        let front = parts.split_last().map_or(&[][..], |(_, front)| front);
        match front {
            [] if self.language == Language::Ruby && self.text(at).starts_with('@') => {
                Of::This(self.type_of_this(at).to_string())
            }
            [] => Of::Itself,
            _ => match (self.type_in_front(front, at), self.own_type(front, start)) {
                (Some(of_type), _) => Of::This(of_type.to_string()),
                (None, Some(of_type)) => Of::Other(of_type),
                (None, None) => Of::Other(front.join(".")),
            },
        }
    }

    /// What stands at a place of a name: a declaration, a new value, or
    /// nothing of these.
    fn bind_at(&self, at: usize) -> Option<Bind> {
        let signs = self.signs_from(at + 1);
        let of = self.owner(at);
        let bind = |scope: Option<Range<usize>>, gives: Gives| {
            Some(Bind {
                at,
                of: of.clone(),
                scope,
                member: None,
                module: None,
                only_in: None,
                home: None,
                gives,
            })
        };
        let start = self.path_of(at).1;
        let stepped = start.checked_sub(2).is_some_and(|sign| {
            let signs = self.signs_from(sign);
            (signs == "++" || signs == "--") && self.follows_closely(start)
        });
        if is_change(&signs) || stepped || self.is_lent(start, at) {
            return bind(None, Gives::Open);
        }
        if of != Of::Itself {
            if is_assignment(&signs) {
                return bind(None, self.gives(at + 2));
            }
            return self
                .target_of_several(at)
                .and_then(|gives| bind(None, gives));
        }
        if let Some(scope) = self.scope_of_a_given_name(at) {
            return bind(Some(scope), Gives::Open);
        }
        if let Some((declares, scope)) = self.in_a_pattern(at) {
            return if declares {
                self.declared_in(at, scope, Gives::Open)
            } else {
                bind(None, Gives::Open)
            };
        }
        if let Some(gives) = self.first_value_of_a_field(at) {
            return Some(Bind {
                of: Of::Other("{".to_string()),
                ..bind(None, gives)?
            });
        }
        let open = self.open_at(at);
        let is_open = |sign: &str| open.is_some_and(|open| self.is_sign(open, sign));
        let head = open
            .and_then(|open| open.checked_sub(1))
            .and_then(|word| self.word(word))
            .unwrap_or("");
        // `const ( ... )`, `var ( ... )` of Go
        let group =
            self.language == Language::Go && is_open("(") && matches!(head, "const" | "var");
        if is_open("[") || (is_open("(") && !group && !STATEMENTS.contains(&head)) {
            // `f(name = value)`: Kotlin and Scala name an argument of the
            // function so. In the others it is a new value.
            let is_argument = self.language == Language::Java && !head.is_empty();
            if !is_assignment(&signs) || is_argument {
                return None;
            }
            let gives = self.gives(at + 2);
            return if matches!(self.language, Language::Php | Language::Ruby) {
                self.declared_in(at, None, gives)
            } else {
                bind(None, gives)
            };
        }
        if let Some(gives) = self.target_of_several(at) {
            return if self.declares_several(at) {
                self.declared_in(at, None, gives)
            } else {
                bind(None, gives)
            };
        }
        let element = self.is_sign(at + 1, "[") && self.follows_closely(at + 1);
        let declares = self.declares_name(at, group);
        if element && !declares {
            // `name[2] = '4'`
            let behind = self.closes(at + 1)? + 1;
            return is_assignment(&self.signs_from(behind))
                .then_some(Gives::Open)
                .and_then(|gives| bind(None, gives));
        }
        if declares {
            let gives = if element && !self.is_constant_array(at) {
                Gives::Open
            } else if signs.starts_with(":=") {
                self.gives(at + 3)
            } else {
                self.declared_value(at)
            };
            // `for (int bits = 512; ...)`, `if (final x = ...)`
            let scope = match open {
                Some(open) if is_open("(") && !group => Some(self.scope_of_statement(open)?),
                _ => self.scope_of_header(at),
            };
            let changes = scope.is_some() && (head.starts_with("for") || self.is_loop(at));
            let gives = if changes { Gives::Open } else { gives };
            return self.declared_in(at, scope, gives);
        }
        if is_assignment(&signs) {
            return bind(None, self.gives(at + 2));
        }
        None
    }

    /// `Conf { bits: 1024 }` of Rust, where it is no definition: the first
    /// value of a field.
    fn first_value_of_a_field(&self, at: usize) -> Option<Gives> {
        let open = self
            .open_at(at)
            .filter(|open| self.language == Language::Rust && self.is_sign(*open, "{"))?;
        let before = at.checked_sub(1)?;
        let begins = before == open || self.is_sign(before, ",");
        let of_a_type = open
            .checked_sub(1)
            .and_then(|name| self.word(name))
            .is_some_and(|word| word.starts_with(|first: char| first.is_ascii_uppercase()));
        let defines = self
            .type_around(open)
            .and_then(|n| self.type_of_number(n))
            .is_some_and(|of_type| of_type.within.start == open);
        if !begins || !of_a_type || defines {
            return None;
        }
        let next = at + 1;
        if self.is_sign(next, ":") && !self.is_sign(next + 1, ":") {
            return Some(self.gives(next + 1));
        }
        (self.is_sign(next, ",") || self.is_sign(next, "}")).then_some(Gives::Open)
    }

    /// Whether the names in front of a sign are declared by it: `a, b := f()`,
    /// `var a, b = 1, 2`, `local a, b = f()`, and always in Ruby.
    fn declares_several(&self, at: usize) -> bool {
        if self.language == Language::Ruby {
            return true;
        }
        let mut place = at;
        for _ in 0..MOST_AROUND {
            let Some(before) = place.checked_sub(1) else {
                break;
            };
            if self.word(before).is_none() && !self.is_sign(before, ",") {
                break;
            }
            place = before;
            if self.word(place).is_some_and(|word| DECLARE.contains(&word)) {
                return true;
            }
        }
        (at + 1..at + MOST_AROUND)
            .take_while(|at| self.word(*at).is_some() || !self.is_sign(*at, "="))
            .take_while(|at| self.kind(*at) != Some(Kind::LineEnd))
            .any(|at| self.is_sign(at, ":") && self.is_sign(at + 1, "="))
    }

    /// A declaration at a place: in the block around it, or in the scope that
    /// is given.
    fn declared_in(&self, at: usize, scope: Option<Range<usize>>, gives: Gives) -> Option<Bind> {
        let block = match scope {
            Some(scope) => Block {
                scope,
                member: None,
                module: None,
            },
            None => self.block_around(at)?,
        };
        Some(Bind {
            at,
            of: Of::Itself,
            scope: Some(block.scope),
            member: block.member,
            module: block.module,
            only_in: None,
            home: None,
            gives,
        })
    }

    /// The tokens in which a name counts that is declared at a place.
    pub(super) fn block_of(&self, at: usize) -> Option<Range<usize>> {
        self.block_around(at).map(|block| block.scope)
    }

    /// The block that a declaration at a place counts in. `None` for a place
    /// inside a value.
    fn block_around(&self, at: usize) -> Option<Block> {
        let plain = |scope: Range<usize>| {
            Some(Block {
                scope,
                member: None,
                module: None,
            })
        };
        let whole = 0..self.tokens.len();
        if self.ends_with_a_word() || self.language == Language::Perl {
            if self.is_variable_of_a_function(at) || self.language == Language::Lua {
                return plain(self.function_around(at).unwrap_or(whole));
            }
            let around = self
                .type_around(at)
                .and_then(|n| Some((n, self.type_of_number(n)?.within.clone())));
            // `my` in a block of Perl.
            let block = (self.language == Language::Perl)
                .then(|| self.curly_around(at))
                .flatten();
            return match (block, around) {
                (Some(block), Some((_, within))) if block.len() < within.len() => plain(block),
                (_, Some((n, within))) => Some(Block {
                    scope: within,
                    member: None,
                    module: Some(n),
                }),
                (block, None) => plain(block.unwrap_or(whole)),
            };
        }
        let mut place = at;
        for _ in 0..MOST_AROUND {
            let Some(open) = self.open_at(place) else {
                return plain(whole);
            };
            place = open;
            if !self.is_sign(open, "{") {
                continue;
            }
            let block = open..self.closes(open)?;
            let of_type = self
                .type_around(open)
                .and_then(|n| Some((n, self.type_of_number(n)?)))
                .filter(|(_, of_type)| of_type.within.start == open);
            if let Some((n, of_type)) = of_type {
                let around = of_type.around.filter(|_| of_type.holds == Holds::Companion);
                let (n, of_type) = around
                    .and_then(|n| Some((n, self.type_of_number(n)?)))
                    .unwrap_or((n, of_type));
                match of_type.holds {
                    Holds::Names => continue,
                    // `namespace { ... }`: its names count around it.
                    Holds::Module if of_type.name.is_empty() => continue,
                    Holds::Module => {
                        return Some(Block {
                            scope: block,
                            member: None,
                            module: Some(n),
                        })
                    }
                    Holds::Members | Holds::Companion => {
                        return Some(Block {
                            scope: of_type.within.clone(),
                            member: Some(n),
                            module: None,
                        })
                    }
                }
            }
            if self.is_a_value(open) {
                return None;
            }
            // `const NAME = ...` of PHP counts in the whole file, a variable
            // in its function.
            let goes_on = self.language == Language::Php
                && (!self.text(at).starts_with('$') || !self.is_body_of_function(open));
            if !goes_on {
                return plain(block);
            }
        }
        None
    }

    fn curly_around(&self, at: usize) -> Option<Range<usize>> {
        let mut place = at;
        for _ in 0..MOST_AROUND {
            place = self.open_at(place)?;
            if self.is_sign(place, "{") {
                return Some(place..self.closes(place)?);
            }
        }
        None
    }

    /// Whether a curly bracket opens an object, a list or a struct, and no
    /// block of statements.
    fn is_a_value(&self, open: usize) -> bool {
        let mut open = open;
        // `[]conf{{...}, {...}}` of Go: what stands around it tells.
        for _ in 0..8 {
            let Some(before) = open.checked_sub(1) else {
                return false;
            };
            let is = |signs: &[&str]| signs.iter().any(|sign| self.is_sign(before, sign));
            match self.language {
                Language::C => return is(&["=", ","]),
                Language::Dart => return is(&["=", ",", "(", "["]),
                Language::JavaScript | Language::Perl => {
                    return is(&["=", ",", "(", "[", ":", "?", "|"])
                        || self.is_word(before, "return")
                }
                Language::Go => {}
                _ => return false,
            }
            let inside = self.kind(before) == Some(Kind::LineEnd) || is(&["{", ","]);
            if !inside {
                return self.is_a_value_of_go(open);
            }
            match self
                .open_at(open)
                .filter(|around| self.is_sign(*around, "{"))
            {
                Some(around) => open = around,
                None => return false,
            }
        }
        false
    }

    /// `conf{`, `[]string{`, and no head of a statement.
    fn is_a_value_of_go(&self, open: usize) -> bool {
        let mut at = open;
        for _ in 0..MOST_AROUND {
            let Some(before) = at.checked_sub(1) else {
                return true;
            };
            at = before;
            match self.kind(at) {
                Some(Kind::Word) => {
                    let begins_a_block = matches!(
                        self.text(at),
                        "func"
                            | "if"
                            | "for"
                            | "switch"
                            | "select"
                            | "else"
                            | "struct"
                            | "interface"
                            | "case"
                            | "default"
                    );
                    if begins_a_block {
                        return false;
                    }
                }
                Some(Kind::Sign) => match self.text(at) {
                    ")" => at = self.opens(at).unwrap_or(at),
                    ";" | "{" | "}" | ":" => return true,
                    _ => {}
                },
                Some(Kind::LineEnd) | None => return true,
                _ => {}
            }
        }
        true
    }

    /// Whether a name is declared at a place of a statement.
    pub(super) fn declares_name(&self, at: usize, group: bool) -> bool {
        let next = at + 1;
        match self.language {
            // Every value makes a variable of the function.
            Language::Php | Language::Ruby => {
                return is_assignment(&self.signs_from(next));
            }
            Language::Go if self.is_sign(next, ":") && self.is_sign(next + 1, "=") => return true,
            Language::Go if group => {
                // The first word of a line.
                return at.checked_sub(1).is_some_and(|before| {
                    self.kind(before) == Some(Kind::LineEnd)
                        || self.is_sign(before, "(")
                        || self.is_sign(before, ";")
                });
            }
            _ => {}
        }
        let Some(before) = self.before(at) else {
            return false;
        };
        if let Some(word) = self.word(before) {
            if DECLARE.contains(&word) {
                return true;
            }
            return self.has_types_in_front() && self.is_typed(at) && self.ends_a_declarator(at);
        }
        if self.is_sign(before, ",") {
            return self.goes_on_with_a_declaration(before) && self.ends_a_declarator(at);
        }
        // `enum { BITS = 1024 };`
        if self.language == Language::C && self.is_sign(before, "{") {
            return self.type_around(at).is_some_and(|n| {
                self.type_of_number(n).is_some_and(|of_type| {
                    of_type.holds == Holds::Names && of_type.within.start == before
                })
            }) && is_assignment(&self.signs_from(next));
        }
        // A field of TypeScript, `name: string = "x"`.
        let field = self.language == Language::JavaScript
            && self
                .open_at(at)
                .and_then(|open| self.type_around(open).map(|n| (open, n)))
                .and_then(|(open, n)| Some((open, self.type_of_number(n)?)))
                .is_some_and(|(open, of_type)| of_type.within.start == open);
        if field && (self.is_sign(next, "=") || self.is_sign(next, ":")) {
            return [";", "{", "}"]
                .iter()
                .any(|sign| self.is_sign(before, sign));
        }
        self.has_types_in_front() && self.is_typed(at) && self.ends_a_declarator(at)
    }

    /// Whether the type of a variable stands in front of its name.
    fn has_types_in_front(&self) -> bool {
        matches!(self.language, Language::C | Language::Java | Language::Dart)
    }

    /// `;`, `,`, `=`, `[` or the end of a bracket behind a name.
    fn ends_a_declarator(&self, at: usize) -> bool {
        let next = at + 1;
        match self.kind(next) {
            None | Some(Kind::LineEnd) => true,
            Some(Kind::Sign) => match self.text(next) {
                "=" => !self.is_sign(next + 1, "="),
                ":" => !self.is_sign(next + 1, ":"),
                sign => matches!(sign, ";" | "," | ")" | "[" | "{" | "("),
            },
            _ => false,
        }
    }

    /// Whether a type stands in front of a name, at the start of a statement
    /// or of an argument.
    pub(super) fn is_typed(&self, at: usize) -> bool {
        let mut place = at;
        for _ in 0..8 {
            let Some(before) = self.before(place) else {
                return false;
            };
            place = before;
            match self.kind(place) {
                Some(Kind::Word) => break,
                Some(Kind::Sign) => match self.text(place) {
                    "*" | "&" | "?" | "." => {}
                    "]" => place = self.opens(place).unwrap_or(place),
                    ">" => match self.before_types_in_brackets(place) {
                        Some(open) => place = open,
                        None => return false,
                    },
                    _ => return false,
                },
                _ => return false,
            }
        }
        let Some(word) = self.word(place) else {
            return false;
        };
        // `class Name {`: the name of a type and no variable.
        let defines = matches!(
            word,
            "class"
                | "interface"
                | "enum"
                | "record"
                | "struct"
                | "union"
                | "trait"
                | "object"
                | "namespace"
                | "extension"
                | "mixin"
                | "package"
        );
        if NO_TYPES.contains(&word) || defines {
            return false;
        }
        // Not `x = a * name`.
        let mut start = self.path(place).1;
        for _ in 0..8 {
            let Some(before) = self.before(start) else {
                return true;
            };
            match self.kind(before) {
                Some(Kind::Word) if NO_TYPES.contains(&self.text(before)) => {
                    return matches!(self.text(before), "extern" | "else" | "do" | "default")
                }
                Some(Kind::Word) => start = before,
                Some(Kind::Sign) => {
                    return matches!(
                        self.text(before),
                        ";" | "{" | "}" | "(" | ")" | "," | ":" | ">" | "]" | "#"
                    )
                }
                _ => return true,
            }
        }
        true
    }

    /// The bracket `<` of the types that end at a place.
    fn before_types_in_brackets(&self, end: usize) -> Option<usize> {
        let mut depth = 0u32;
        for at in (end.saturating_sub(MOST_AROUND)..=end).rev() {
            match self.kind(at)? {
                Kind::Word | Kind::LineEnd => {}
                Kind::Sign => match self.text(at) {
                    ">" => depth += 1,
                    "<" => {
                        depth = depth.checked_sub(1)?;
                        if depth == 0 {
                            return Some(at);
                        }
                    }
                    "," | "." | "?" | "[" | "]" | "*" | "&" | ":" => {}
                    _ => return None,
                },
                _ => return None,
            }
        }
        None
    }

    /// `int a = 1, name = 2;`, by the comma in front of the name.
    fn goes_on_with_a_declaration(&self, comma: usize) -> bool {
        let mut at = comma;
        for _ in 0..200 {
            let Some(before) = at.checked_sub(1) else {
                break;
            };
            match self.kind(before) {
                Some(Kind::Sign) => match self.text(before) {
                    ")" | "]" | "}" => match self.opens(before) {
                        Some(open) => {
                            at = open;
                            continue;
                        }
                        None => break,
                    },
                    ";" | "{" | "(" | "[" => break,
                    _ => {}
                },
                Some(Kind::LineEnd) | None => break,
                _ => {}
            }
            at = before;
        }
        let Some(first) = self.word(at) else {
            return false;
        };
        if DECLARE.contains(&first) {
            return true;
        }
        let second = at + 1;
        self.has_types_in_front()
            && !NO_TYPES.contains(&first)
            && (self.word(second).is_some()
                || ["*", "<", "&", "["]
                    .iter()
                    .any(|sign| self.is_sign(second, sign)))
    }

    /// The value in a declaration, behind the type if there is one.
    fn declared_value(&self, at: usize) -> Gives {
        let mut place = at + 1;
        for _ in 0..40 {
            match self.kind(place) {
                None | Some(Kind::LineEnd) => return Gives::Nothing,
                Some(Kind::Sign) => match self.text(place) {
                    "=" => {
                        return if is_assignment(&self.signs_from(place)) {
                            self.gives(place + 1)
                        } else {
                            Gives::Open
                        };
                    }
                    ";" | "," | ")" | "}" | "]" => return Gives::Nothing,
                    // `var name: String { ... }`, `int name(5);`
                    "{" => return Gives::Open,
                    "(" if place == at + 1 => return Gives::Open,
                    "(" | "[" => place = self.closes(place).unwrap_or(place),
                    _ => {}
                },
                Some(Kind::Word) if matches!(self.text(place), "by" | "in" | "of") => {
                    return Gives::Open
                }
                Some(Kind::Word)
                    if self.line(place) != self.line(place - 1)
                        && self.language == Language::Java =>
                {
                    return Gives::Nothing;
                }
                _ => {}
            }
            place += 1;
        }
        Gives::Open
    }

    /// `f(&name)`, `f(&a.name)`, `f(&mut name)`: another function may give it
    /// a value. The name begins at one place and ends at the other one.
    fn is_lent(&self, start: usize, at: usize) -> bool {
        let Some(sign) = start.checked_sub(1) else {
            return false;
        };
        if self.language == Language::Rust {
            let lent = sign
                .checked_sub(1)
                .is_some_and(|before| self.is_sign(before, "&"));
            return lent && self.is_word(sign, "mut");
        }
        let takes_a_place = matches!(
            self.language,
            Language::C | Language::Go | Language::Php | Language::Swift
        );
        let lends = (takes_a_place && self.is_sign(sign, "&"))
            || (self.language == Language::Perl && self.is_sign(sign, "\\"));
        let ends = [",", ")", ";", "]", "}", ":"]
            .iter()
            .any(|sign| self.is_sign(at + 1, sign));
        let Some(before) = self.before(sign).filter(|_| lends && ends) else {
            return false;
        };
        // `(void *)&name`, and not `a & name`.
        let behind_a_type = self.is_sign(before, ")")
            && before
                .checked_sub(1)
                .is_some_and(|star| self.is_sign(star, "*"));
        behind_a_type
            || self.is_word(before, "return")
            || ["(", ",", "=", "{", "[", ":", "?"]
                .iter()
                .any(|sign| self.is_sign(before, sign))
    }

    /// `a, name = f()`, `name, b := 1, 2`: the value of one of several names
    /// in front of a sign, where it is not in brackets.
    fn target_of_several(&self, at: usize) -> Option<Gives> {
        if !matches!(
            self.language,
            Language::Go | Language::Ruby | Language::Lua | Language::Swift
        ) {
            return None;
        }
        let start = self.path_of(at).1;
        let comma_before = start
            .checked_sub(1)
            .is_some_and(|before| self.is_sign(before, ","));
        if !comma_before && !self.is_sign(at + 1, ",") {
            return None;
        }
        // The names in front of this one, and those behind it.
        let mut nth = 0;
        let mut place = start;
        while let Some(comma) = place.checked_sub(1).filter(|at| self.is_sign(*at, ",")) {
            let last = comma
                .checked_sub(1)
                .filter(|last| self.word(*last).is_some())?;
            place = self.path_of(last).1;
            nth += 1;
            if nth > 16 {
                return None;
            }
        }
        // `f(a, name = 1)` is an argument, `x := f(a, b)` no list of names.
        if let Some(before) = place.checked_sub(1) {
            let begins = self.kind(before) == Some(Kind::LineEnd)
                || ["{", "}", ";", ")"]
                    .iter()
                    .any(|sign| self.is_sign(before, sign))
                || self.word(before).is_some();
            if !begins {
                return None;
            }
        }
        let mut names = nth + 1;
        let mut end = at + 1;
        while self.is_sign(end, ",") {
            let mut last = end + 1;
            self.word(last)?;
            while self.is_joint(last + 1) {
                last = self.next(last + 2 + usize::from(!self.is_sign(last + 1, ".")));
            }
            names += 1;
            end = last + 1;
            if names > 16 {
                return None;
            }
        }
        // The type of `var a, b int = 1, 2`.
        if self.language == Language::Go && self.word(end).is_some() {
            end += 1;
        }
        let signs = self.signs_from(end);
        let from = if signs.starts_with(":=") {
            end + 2
        } else if is_assignment(&signs) {
            end + 1
        } else {
            return None;
        };
        if self.is_word(self.next(from), "range") {
            return Some(Gives::Open);
        }
        let last = (from..self.tokens.len().min(from + MOST_OF_A_HEAD))
            .find(|at| self.kind(*at) == Some(Kind::LineEnd) || self.is_sign(*at, ";"))
            .unwrap_or(self.tokens.len());
        let values = self.parts(from, last);
        let value = values.get(nth).filter(|_| values.len() == names);
        Some(match value {
            Some(value) if value.len() == 1 => self.gives(value.start),
            _ => Gives::Open,
        })
    }

    /// `[a, name] = f()`, `let Some(name) = f()`, `my ($name) = @_`: whether a
    /// name in brackets gets a value there, and whether it is declared by it.
    fn in_a_pattern(&self, at: usize) -> Option<(bool, Option<Range<usize>>)> {
        // `let (a, b) = `, `if let Some(name) = `
        let mut open = self.open_at(at)?;
        for _ in 0..4 {
            let close = self.closes(open)?;
            let mut first = open;
            let mut keyword = None;
            for _ in 0..8 {
                let Some(before) = self.before(first) else {
                    break;
                };
                if let Some(word) = self.word(before) {
                    if DECLARE.contains(&word) {
                        keyword = Some(before);
                        break;
                    }
                    if NO_TYPES.contains(&word) || STATEMENTS.contains(&word) {
                        break;
                    }
                } else if !self.is_sign(before, ":") {
                    break;
                }
                first = before;
            }
            let head = open.checked_sub(1).and_then(|before| self.word(before));
            // `list[n] = `, `f(x).y = ` are none.
            let begins = keyword.is_some()
                || head.is_none_or(|word| matches!(word, "list" | "array"))
                    && !open.checked_sub(1).is_some_and(|before| {
                        [")", "]"].iter().any(|sign| self.is_sign(before, sign))
                    });
            let mut signs = self.signs_from(close + 1);
            if signs == ":" && keyword.is_some() {
                // `let [a, b]: T = `
                let equals = (close + 2..close + 40).find(|at| {
                    self.is_sign(*at, "=") || self.is_sign(*at, ";") || self.kind(*at).is_none()
                });
                signs = equals.map_or_else(String::new, |at| self.signs_from(at));
            }
            // A value inside the pattern is no name of it.
            let is_name = [",", ")", "]", "}", "=", ":"]
                .iter()
                .any(|sign| self.is_sign(at + 1, sign));
            if begins && is_name && is_assignment(&signs) {
                let scope = keyword.and_then(|keyword| self.scope_of_condition(keyword, close));
                let makes = matches!(self.language, Language::Php | Language::Ruby);
                return Some((keyword.is_some() || makes, scope));
            }
            open = self.open_at(open)?;
        }
        None
    }

    /// `if let Some(name) = value {`: the name counts in that block only.
    fn scope_of_condition(&self, keyword: usize, from: usize) -> Option<Range<usize>> {
        let before = self.before(keyword).and_then(|at| self.word(at))?;
        if !matches!(before, "if" | "while") {
            return None;
        }
        let open = (from..from + MOST_OF_A_HEAD).find(|at| self.is_sign(*at, "{"))?;
        Some(keyword..self.closes(open)?)
    }

    /// `if x := f(); x {`, `for i := 0; ...`: the block of the statement in
    /// whose head a name is declared (Go, Swift, Rust).
    fn scope_of_header(&self, at: usize) -> Option<Range<usize>> {
        if !matches!(
            self.language,
            Language::Go | Language::Swift | Language::Rust | Language::Lua
        ) {
            return None;
        }
        let mut first = at;
        for _ in 0..12 {
            let before = first.checked_sub(1)?;
            match self.kind(before)? {
                Kind::Word if matches!(self.text(before), "if" | "for" | "switch" | "while") => {
                    let open = (at..at + MOST_OF_A_HEAD).find(|at| self.is_sign(*at, "{"))?;
                    let mut end = self.closes(open)?;
                    for _ in 0..MOST_AROUND {
                        if !self.is_word(end + 1, "else") {
                            break;
                        }
                        let open =
                            (end + 1..end + MOST_OF_A_HEAD).find(|at| self.is_sign(*at, "{"))?;
                        end = self.closes(open)?;
                    }
                    return Some(before..end);
                }
                Kind::Word => {}
                Kind::Sign if self.is_sign(before, ",") => {}
                _ => return None,
            }
            first = before;
        }
        None
    }

    /// Whether the head of a loop stands in front of a name.
    fn is_loop(&self, at: usize) -> bool {
        (at.saturating_sub(12)..at)
            .rev()
            .take_while(|at| self.word(*at).is_some() || self.is_sign(*at, ","))
            .any(|at| self.is_word(at, "for"))
    }

    /// Round brackets of a statement and what belongs to it.
    fn scope_of_statement(&self, open: usize) -> Option<Range<usize>> {
        let close = self.closes(open)?;
        let from = self.next(close + 1);
        let end = if self.is_sign(from, "{") {
            self.closes(from)?
        } else {
            let end = self.end_of_tls_value(from);
            // `for (...) if (x) { ... }`
            self.closes(end.saturating_sub(1)).unwrap_or(end)
        };
        Some(open..end)
    }

    // ---- names that somebody else gives a value

    /// The scope of a name that a caller, a loop or a `catch` gives a value.
    fn scope_of_a_given_name(&self, at: usize) -> Option<Range<usize>> {
        let of_a_loop = self.scope_of_a_loop(at).map(|scope| {
            // PHP and Ruby have no blocks for it.
            if self.is_variable_of_a_function(at) {
                self.function_around(at).unwrap_or(0..self.tokens.len())
            } else {
                scope
            }
        });
        of_a_loop
            .or_else(|| self.scope_of_a_lambda(at))
            .or_else(|| self.scope_between_bars(at))
            .or_else(|| self.scope_of_an_argument(at))
    }

    /// `for (T name : all)`, `for name in all {`, `foreach ($all as $name)`.
    fn scope_of_a_loop(&self, at: usize) -> Option<Range<usize>> {
        let open = self.open_at(at);
        let head = open
            .filter(|open| self.is_sign(*open, "("))
            .and_then(|open| open.checked_sub(1))
            .and_then(|word| self.word(word))
            .unwrap_or("");
        let next = at + 1;
        let taken = self.is_word(next, "in")
            || self.is_word(next, "of")
            || (self.is_sign(next, "<") && self.is_sign(next + 1, "-"))
            || (self.is_sign(next, ":") && !self.is_sign(next + 1, ":"));
        if matches!(head, "for" | "foreach") {
            let open = open?;
            let as_name = self.language == Language::Php
                && (open..at).rev().take(8).any(|at| self.is_word(at, "as"));
            // Not what the loop goes over.
            let behind = (open..at)
                .any(|at| self.is_word(at, "in") || (self.is_sign(at, ":") && head == "for"));
            return (as_name || (taken && !behind))
                .then(|| self.scope_of_statement(open))
                .flatten();
        }
        if head == "catch" {
            return (self.is_sign(next, ")"))
                .then(|| self.scope_of_statement(open?))
                .flatten();
        }
        // `for bits < 10 {` of Go goes over nothing.
        if self.language == Language::Go && !self.is_sign(next, ":") && !self.is_sign(next, ",") {
            return None;
        }
        // Without brackets around it.
        if !matches!(
            self.language,
            Language::Rust
                | Language::Swift
                | Language::Ruby
                | Language::Lua
                | Language::Perl
                | Language::Go
        ) {
            return None;
        }
        let mut word = at;
        for _ in 0..10 {
            word = word.checked_sub(1)?;
            match self.kind(word)? {
                Kind::Word if matches!(self.text(word), "for" | "foreach") => break,
                Kind::Word if matches!(self.text(word), "my" | "our" | "mut" | "ref" | "_") => {}
                Kind::Word if self.is_sign(word + 1, ",") => {}
                Kind::Sign if [",", "(", "&"].iter().any(|sign| self.is_sign(word, sign)) => {}
                _ => return None,
            }
        }
        if !matches!(self.word(word), Some("for" | "foreach")) {
            return None;
        }
        let end = match self.language {
            Language::Ruby => return Some(self.scope_of_a_block(word)),
            Language::Lua => return Some(self.scope_of_a_block(word)),
            _ => (at..at + MOST_OF_A_HEAD)
                .find(|at| self.is_sign(*at, "{"))
                .and_then(|open| self.closes(open))?,
        };
        Some(word..end)
    }

    /// A block that ends with `end`, by the column of its first line.
    fn scope_of_a_block(&self, from: usize) -> Range<usize> {
        let (column, _) = self.place_in_line(from);
        let line = self.line(from);
        let last = self.tokens.len().min(from + 20_000);
        let end = (from..last).find(|at| {
            self.is_word(*at, "end") && {
                let (here, first) = self.place_in_line(*at);
                self.line(*at) == line || (first && here <= column)
            }
        });
        self.spend(end.unwrap_or(last).saturating_sub(from));
        from..end.unwrap_or(self.tokens.len())
    }

    /// `name -> ...`, `{ a, name -> ... }`, `name => ...`, `{ name in ... }`.
    fn scope_of_a_lambda(&self, at: usize) -> Option<Range<usize>> {
        if !matches!(
            self.language,
            Language::Java | Language::Swift | Language::Dart | Language::Rust
        ) {
            return None;
        }
        let arrow = |at: usize| {
            self.is_sign(at + 1, ">")
                && self.follows_closely(at + 1)
                && match self.language {
                    Language::Java => self.is_sign(at, "-") || self.is_sign(at, "="),
                    Language::Dart | Language::Rust => self.is_sign(at, "="),
                    _ => false,
                }
        };
        if self.language == Language::Swift {
            let brackets = self.open_at(at).filter(|open| self.is_sign(*open, "("));
            let brace = brackets
                .and_then(|open| open.checked_sub(1))
                .filter(|brace| self.is_sign(*brace, "{"));
            if let (Some(brackets), Some(brace)) = (brackets, brace) {
                let close = self.closes(brackets)?;
                let is_head = (close..close + 24)
                    .take_while(|at| !self.is_sign(*at, "{") && !self.is_sign(*at, "}"))
                    .any(|at| self.is_word(at, "in"));
                return is_head.then_some(brace..self.closes(brace)?);
            }
        }
        let is_constant = self.text(at).bytes().all(|byte| !byte.is_ascii_lowercase());
        // The end of the names, also of those in brackets.
        let mut first = at;
        let mut last = at;
        let mut open = self.open_at(at);
        for _ in 0..4 {
            let Some(around) = open.filter(|open| self.is_sign(*open, "(")) else {
                break;
            };
            let close = self.closes(around)?;
            let behind = close + 1;
            if !(arrow(behind)
                || self.is_word(behind, "in")
                || self.is_sign(behind, ",")
                || (self.language == Language::Rust && self.is_sign(behind, "|")))
            {
                break;
            }
            first = around;
            last = close;
            open = self.open_at(around);
        }
        let mut end = last + 1;
        // `{ name: String -> ... }`, `{ a, name -> ... }`
        for _ in 0..MOST_AROUND {
            let goes_on = self.is_sign(end, ",")
                || self.is_sign(end, "?")
                || self.is_sign(end, "<")
                || self.is_sign(end, ".")
                || (self.is_sign(end, ">") && !self.is_sign(end - 1, "-"))
                || (self.is_sign(end, ":") && !self.is_sign(end + 1, ":"))
                || (self.word(end).is_some() && !self.is_word(end, "in"));
            if !goes_on
                || (self.is_sign(end, ",") && !open.is_some_and(|open| self.is_sign(open, "{")))
            {
                break;
            }
            end += 1;
        }
        let of_swift = self.language == Language::Swift && self.is_word(end, "in");
        if !arrow(end) && !of_swift {
            return None;
        }
        let in_brace = open.is_some_and(|open| {
            self.is_sign(open, "{")
                && (open + 1..first).all(|at| self.word(at).is_some() || self.is_sign(at, ","))
                && !(open + 1..first).any(|at| self.is_word(at, "case"))
        });
        let case = (first.saturating_sub(8)..first)
            .rev()
            .take_while(|at| !self.is_sign(*at, ";") && !self.is_sign(*at, "}"))
            .any(|at| self.is_word(at, "case") || self.is_word(at, "when"));
        if of_swift && !in_brace {
            return None;
        }
        // A constant in front of the arrow of a choice is compared.
        if (self.language == Language::Rust || case)
            && (is_constant || self.language == Language::Java)
        {
            let of_scala = self.is_sign(end, "=") && !is_constant;
            if !of_scala {
                return None;
            }
        }
        let body = self.next(end + 2);
        let until = match open {
            Some(open) if in_brace && self.language != Language::Rust => self.closes(open)?,
            _ if self.is_sign(body, "{") => self.closes(body)?,
            _ => self.end_of_tls_value(body),
        };
        Some(first..until)
    }

    /// `|a, name| ...` of Rust and Ruby.
    fn scope_between_bars(&self, at: usize) -> Option<Range<usize>> {
        if !matches!(self.language, Language::Rust | Language::Ruby) {
            return None;
        }
        let is_between = |at: usize| {
            self.word(at).is_some()
                || [
                    ",", ":", "&", "*", "(", ")", "<", ">", "'", "[", "]", ";", "=",
                ]
                .iter()
                .any(|sign| self.is_sign(at, sign))
        };
        let first = (at.saturating_sub(40)..at)
            .rev()
            .take_while(|at| is_between(*at) || self.is_sign(*at, "|"))
            .find(|at| self.is_sign(*at, "|"))?;
        let last = (at + 1..at + 40)
            .take_while(|at| is_between(*at) || self.is_sign(*at, "|"))
            .find(|at| self.is_sign(*at, "|"))?;
        let before = first.checked_sub(1)?;
        let begins = self
            .word(before)
            .is_some_and(|word| matches!(word, "do" | "move" | "return" | "async"))
            || ["(", ",", "=", "{", "[", ";", ">"]
                .iter()
                .any(|sign| self.is_sign(before, sign));
        // The type of an argument is no name.
        let of_type = self.is_sign(at - 1, ":") || self.is_sign(at - 1, "<");
        if !begins || of_type {
            return None;
        }
        if self.is_word(before, "do") {
            let block = self.scope_of_a_block(before);
            return Some(first..block.end);
        }
        if self.language == Language::Ruby {
            let open = self.open_at(at)?;
            return Some(first..self.closes(open)?);
        }
        let mut body = last + 1;
        if self.is_sign(body, "-") && self.is_sign(body + 1, ">") {
            body = (body..body + 40).find(|at| self.is_sign(*at, "{"))?;
        }
        let end = if self.is_sign(body, "{") {
            self.closes(body)?
        } else {
            self.end_of_tls_value(body)
        };
        Some(first..end)
    }

    /// The argument of a function that the file defines.
    fn scope_of_an_argument(&self, at: usize) -> Option<Range<usize>> {
        // `def f name, other` of Ruby
        if self.language == Language::Ruby {
            let line = self.line(at);
            let def = (at.saturating_sub(MOST_AROUND)..at)
                .rev()
                .take_while(|at| self.line(*at) == line && self.kind(*at) != Some(Kind::LineEnd))
                .find(|at| self.is_word(*at, "def"))?;
            let name = self.path_behind(def + 1);
            let end = self.closes(name + 1).unwrap_or_else(|| {
                (name..name + 400)
                    .find(|at| self.kind(*at) == Some(Kind::LineEnd) || self.is_sign(*at, ";"))
                    .unwrap_or(name)
            });
            let given = (name + 1..end).contains(&at)
                && !(at
                    .checked_sub(1)
                    .is_some_and(|before| self.is_sign(before, "=") || self.is_sign(before, ":")));
            return given.then(|| self.function_around(at)).flatten();
        }
        // `f({String name})` of Dart
        let open = self.open_at(at).map(|open| {
            open.checked_sub(1)
                .filter(|before| self.language == Language::Dart && self.is_sign(*before, "("))
                .unwrap_or(open)
        });
        let open = open.filter(|open| self.is_sign(*open, "("))?;
        let close = self.closes(open)?;
        // In front of this name in its part: a default value or a type?
        let mut first = at;
        let mut steps = 0;
        while first > open + 1 {
            steps += 1;
            if steps > MOST_OF_A_HEAD {
                return None;
            }
            let before = first - 1;
            if self.is_sign(before, ",") {
                break;
            }
            if self.is_sign(before, "=")
                || (self.is_sign(before, ":") && self.language != Language::C)
            {
                return None;
            }
            first = self.opens(before).unwrap_or(before);
        }
        let next = at + 1;
        let ends = [",", ")", "=", ":", "["]
            .iter()
            .any(|sign| self.is_sign(next, sign))
            && !(self.is_sign(next, ":") && self.is_sign(next + 1, ":"));
        let announced = self.is_announced(open);
        let is_name = if self.language == Language::Go {
            first == at && announced
        } else if announced {
            ends
        } else if self.has_types_in_front() {
            // `(name) { ... }` of Dart
            let lambda = self.language == Language::Dart
                && self.is_sign(close + 1, "{")
                && open
                    .checked_sub(1)
                    .is_none_or(|before| self.word(before).is_none());
            ends && (self.is_typed(at) || lambda)
        } else {
            false
        };
        if !is_name {
            return None;
        }
        // `function f(name) ... end`
        if self.language == Language::Lua {
            return self.function_around(at);
        }
        let head = open.checked_sub(1).and_then(|before| self.word(before));
        if !announced && head.is_some_and(|word| STATEMENTS.contains(&word) || word == "return") {
            return None;
        }
        let end = self.end_of_body(close)?;
        // A variable of PHP is the same one in the whole function, whether a
        // caller gives it a value or the function.
        let start = self
            .opens(end)
            .filter(|_| self.language == Language::Php)
            .unwrap_or(open);
        Some(start..end)
    }

    /// The last word of `self.name` behind `def`.
    fn path_behind(&self, from: usize) -> usize {
        let mut last = from;
        while self.is_sign(last + 1, ".") && self.word(last + 2).is_some() {
            last += 2;
        }
        last
    }

    /// Whether a word in front of round brackets says that they are those of
    /// a function: `fun f(`, `func (c *conf) f(`, `class A(`.
    fn is_announced(&self, open: usize) -> bool {
        if self.language == Language::C {
            return false;
        }
        let mut at = open;
        for _ in 0..24 {
            let Some(before) = at.checked_sub(1) else {
                return false;
            };
            at = before;
            match self.kind(at) {
                Some(Kind::Word) => match self.text(at) {
                    "fun" | "func" | "function" | "fn" | "def" | "sub" => return true,
                    "class" | "record" | "constructor" => {
                        return self.language != Language::Rust && self.joined(at).is_none()
                    }
                    "init" if self.language == Language::Swift => return self.joined(at).is_none(),
                    word if NO_TYPES.contains(&word) => return false,
                    _ => {}
                },
                Some(Kind::Sign) => match self.text(at) {
                    "." | "*" | "&" | "?" | "<" | ">" | ":" | "," | "'" => {}
                    ")" if matches!(self.language, Language::Go | Language::Java) => {
                        match self.opens(at) {
                            Some(open) => at = open,
                            None => return false,
                        }
                    }
                    _ => return false,
                },
                _ => return false,
            }
        }
        false
    }

    /// The end of the body of a function whose arguments close at a place.
    fn end_of_body(&self, close: usize) -> Option<usize> {
        let from = self.next(close + 1);
        let mut at = from;
        while at < from + MOST_OF_A_HEAD {
            match self.kind(at)? {
                Kind::Sign => match self.text(at) {
                    "{" => return self.closes(at),
                    "(" | "[" => at = self.closes(at)?,
                    sign @ ("=" | "-") => {
                        let arrow = self.is_sign(at + 1, ">");
                        // `fun f(name) = ...`, and not `(name) == ...`.
                        let has_short_bodies = matches!(
                            self.language,
                            Language::Java | Language::Dart | Language::JavaScript | Language::Php
                        );
                        if sign == "=" && (self.is_sign(at + 1, "=") || !has_short_bodies) {
                            return None;
                        }
                        if sign == "-" && !(arrow && self.language == Language::Java) {
                            at += 1;
                            continue;
                        }
                        let body = self.next(at + 1 + usize::from(arrow));
                        return if self.is_sign(body, "{") {
                            self.closes(body)
                        } else {
                            Some(self.end_of_tls_value(body))
                        };
                    }
                    ";" | "}" | ")" | "]" => return None,
                    "," if at == from => return None,
                    _ => {}
                },
                Kind::Word if self.language == Language::C && self.is_word(at, "const") => {}
                Kind::Word if NEXT.contains(&self.text(at)) => return None,
                Kind::LineEnd if self.language == Language::Go => return None,
                Kind::Text | Kind::Number => return None,
                _ => {}
            }
            at += 1;
        }
        None
    }
}
