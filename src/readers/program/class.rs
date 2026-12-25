//! Compiled Java: the classes that a class file calls, and the text that such
//! a call is given (`Cipher.getInstance("DES/ECB/PKCS5Padding")`).
//!
//! The form is that of "The Java Virtual Machine Specification", chapters 4
//! and 6. The whole file is gone through by the lengths that it states:
//! instructions stand in the code of its methods and nowhere else, and a file
//! that does not end with its last part was cut off or is damaged.
//!
//! The text of a call is looked for backwards from the call, on every way by
//! which the method gets there. Where a way brings something else than a text
//! (an argument, a field, the result of another call), the algorithm is
//! chosen at run time, and that is said beside the texts.

use std::collections::{BTreeMap, BTreeSet};

use super::dex::{Work, MOST_STEPS};
use super::known::{self, Call};
use super::part::{Order, Part};
use super::{How, Tables};
use crate::error::Result;

const ORDER: Order = Order::Big;

/// How many bytes each instruction takes, by its number, sixteen in a line.
/// Where a 0 stands, that depends on what is behind the number.
const WIDTHS: &[u8] = b"\
1111111111111111\
2323322222111111\
1111111111111111\
1111112222211111\
1111111111111111\
1111111111111111\
1111111111111111\
1111111111111111\
1111311111111111\
1111111113333333\
3333333332001111\
1133333335532311\
3311043355";

/// How many places of the stack each instruction takes. A `long` and a
/// `double` have two. Where a `?` stands, that depends on what it names.
const TAKES: &[u8] = b"\
0000000000000000\
0000000000000000\
0000000000000022\
2222221212111112\
2221111222211113\
4343333121232342\
2424242424242424\
2424121223232324\
2424011122211122\
2111422441111112\
2222222000111212\
10?????????01111\
1111??1100";

/// How many places of the stack each instruction gives.
const GIVES: &[u8] = b"\
0111111112211122\
1111212121111122\
2211112222111112\
1211110000000000\
0000000000000000\
0000000002344562\
1212121212121212\
1212121212121212\
1212021211212212\
1111111110000000\
0000000010000000\
00?????????11110\
1100?10001";

/// The number that a table of instructions has for one of them.
fn digit(table: &[u8], number: u8) -> Option<usize> {
    let digit = table.get(usize::from(number))?.checked_sub(b'0')?;
    (digit < 10).then_some(usize::from(digit))
}

const LDC: u8 = 0x12;
const LDC_WIDE: u8 = 0x13;
const DUP: u8 = 0x59;
const DUP2_X2: u8 = 0x5E;
const SWAP: u8 = 0x5F;
const IINC: u8 = 0x84;
const IF: u8 = 0x99;
const GOTO: u8 = 0xA7;
const JSR: u8 = 0xA8;
const RET: u8 = 0xA9;
const TABLE_SWITCH: u8 = 0xAA;
const LOOKUP_SWITCH: u8 = 0xAB;
const RETURN: u8 = 0xB1;
const GET_STATIC: u8 = 0xB2;
const PUT_STATIC: u8 = 0xB3;
const GET_FIELD: u8 = 0xB4;
const PUT_FIELD: u8 = 0xB5;
const INVOKE_VIRTUAL: u8 = 0xB6;
const INVOKE_STATIC: u8 = 0xB8;
const INVOKE_INTERFACE: u8 = 0xB9;
const INVOKE_DYNAMIC: u8 = 0xBA;
const ATHROW: u8 = 0xBF;
const CHECK_CAST: u8 = 0xC0;
const WIDE: u8 = 0xC4;
const NEW_ARRAYS: u8 = 0xC5;
const IF_NULL: u8 = 0xC6;
const IF_NOT_NULL: u8 = 0xC7;
const GOTO_WIDE: u8 = 0xC8;
const JSR_WIDE: u8 = 0xC9;

/// The most bytes of the code of one method (section 4.7.3).
const MOST_CODE: usize = 65_535;

/// Whether a file is compiled Java: its first four bytes, and a version of
/// the format that exists.
pub(super) fn is(head: &[u8]) -> bool {
    head.starts_with(&[0xCA, 0xFE, 0xBA, 0xBE])
        && ORDER
            .u16(head, 6)
            .is_some_and(|major| (45..1000).contains(&major))
}

#[derive(Debug, Clone, Copy)]
enum Constant {
    /// A text, by its place and its length
    Text(usize, usize),
    /// A class, by the number of its name
    Class(u16),
    /// A text as a value, by its number
    String(u16),
    /// A method: its class, and its name with its type
    Method(u16, u16),
    /// A field, or a method that is worked out at run time: its name with its
    /// type
    Typed(u16),
    /// A name and a type
    NameAndType(u16, u16),
    /// A method or a field that is handed on as a value, by its number
    Handle(u16),
    /// Anything else
    Other,
}

struct Pool<'a> {
    data: &'a [u8],
    constants: Vec<Constant>,
    end: usize,
}

impl<'a> Pool<'a> {
    fn read(data: &'a [u8]) -> Option<Self> {
        let count = usize::from(ORDER.u16(data, 8)?);
        let mut constants = vec![Constant::Other];
        let mut at = 10usize;
        while constants.len() < count {
            let tag = *data.get(at)?;
            let first = || ORDER.u16(data, at + 1);
            let second = || ORDER.u16(data, at + 3);
            let (constant, size) = match tag {
                1 => {
                    let length = usize::from(first()?);
                    data.get(at + 3..at + 3 + length)?;
                    (Constant::Text(at + 3, length), 3 + length)
                }
                3 | 4 => (Constant::Other, 5),
                5 | 6 => (Constant::Other, 9),
                7 => (Constant::Class(first()?), 3),
                8 => (Constant::String(first()?), 3),
                9 | 17 | 18 => (Constant::Typed(second()?), 5),
                10 | 11 => (Constant::Method(first()?, second()?), 5),
                12 => (Constant::NameAndType(first()?, second()?), 5),
                15 => (Constant::Handle(ORDER.u16(data, at + 2)?), 4),
                16 | 19 | 20 => (Constant::Other, 3),
                _ => return None,
            };
            constants.push(constant);
            // A number of 64 bits takes two numbers of the table.
            if matches!(tag, 5 | 6) {
                constants.push(Constant::Other);
            }
            at += size;
        }
        data.get(..at)?;
        Some(Self {
            data,
            constants,
            end: at,
        })
    }

    fn at(&self, index: u16) -> Constant {
        self.constants
            .get(usize::from(index))
            .copied()
            .unwrap_or(Constant::Other)
    }

    fn text(&self, index: u16) -> Option<&'a str> {
        let Constant::Text(at, length) = self.at(index) else {
            return None;
        };
        std::str::from_utf8(self.data.get(at..at + length)?).ok()
    }

    fn class(&self, index: u16) -> Option<&'a str> {
        match self.at(index) {
            Constant::Class(name) => self.text(name),
            _ => None,
        }
    }

    /// The type of the method or the field at `index`.
    fn kind(&self, index: u16) -> Option<&'a str> {
        let (Constant::Method(_, name) | Constant::Typed(name)) = self.at(index) else {
            return None;
        };
        match self.at(name) {
            Constant::NameAndType(_, kind) => self.text(kind),
            _ => None,
        }
    }

    /// The class and the name of the method at `index`.
    fn method(&self, index: u16) -> Option<(&'a str, &'a str)> {
        let Constant::Method(class, name) = self.at(index) else {
            return None;
        };
        match self.at(name) {
            Constant::NameAndType(name, _) => Some((self.class(class)?, self.text(name)?)),
            _ => None,
        }
    }
}

/// How many places of the stack the first value of a list of types takes, and
/// the rest of the list.
fn place(kinds: &str) -> Option<(usize, &str)> {
    let value = kinds.trim_start_matches('[');
    let (size, rest) = match value.split_at_checked(1)? {
        ("L", rest) => (1, rest.split_once(';')?.1),
        ("J" | "D", rest) => (2, rest),
        ("B" | "C" | "F" | "I" | "S" | "Z", rest) => (1, rest),
        _ => return None,
    };
    // An array is one object, whatever is in it.
    let array = value.len() < kinds.len();
    Some((if array { 1 } else { size }, rest))
}

/// How many places of the stack the arguments of a method take, and its
/// result, by its type: three and none for `(Ljava/lang/String;J)V`.
fn places(kind: &str) -> Option<(usize, usize)> {
    let mut rest = kind.strip_prefix('(')?;
    let mut takes = 0usize;
    let result = loop {
        if let Some(result) = rest.strip_prefix(')') {
            break result;
        }
        let (size, behind) = place(rest)?;
        takes = takes.saturating_add(size);
        rest = behind;
    };
    let gives = if result == "V" { 0 } else { place(result)?.0 };
    Some((takes, gives))
}

/// A place in the file that moves on with everything that is read.
#[derive(Clone, Copy)]
struct Rest<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> Rest<'a> {
    fn n2(&mut self) -> Option<usize> {
        let number = ORDER.u16(self.data, self.at)?;
        self.at += 2;
        Some(usize::from(number))
    }

    fn n4(&mut self) -> Option<usize> {
        let number = ORDER.u32(self.data, self.at)?;
        self.at += 4;
        usize::try_from(number).ok()
    }

    /// The next bytes: fewer than asked for when the file ends before.
    fn up_to(&mut self, count: usize) -> &'a [u8] {
        let rest = self.data.get(self.at..).unwrap_or_default();
        let bytes = rest.get(..count).unwrap_or(rest);
        self.at += bytes.len();
        bytes
    }

    fn skip(&mut self, count: usize) -> Option<()> {
        (self.up_to(count).len() == count).then_some(())
    }
}

/// The code of a method, and where its work goes on after an exception.
struct Method<'a> {
    code: &'a [u8],
    handlers: &'a [u8],
}

/// Go through everything behind the constants, and collect the code of the
/// methods. `None` when the file does not end where it says.
fn behind<'a>(pool: &Pool<'a>, methods: &mut Vec<Method<'a>>) -> Option<()> {
    let mut rest = Rest {
        data: pool.data,
        at: pool.end,
    };
    // The access, the class itself, and the one that it extends.
    rest.skip(6)?;
    let interfaces = rest.n2()?;
    rest.skip(2 * interfaces)?;
    // The fields and the methods have the same form.
    for of_methods in [false, true] {
        for _ in 0..rest.n2()? {
            // The access, the name and the type.
            rest.skip(6)?;
            for _ in 0..rest.n2()? {
                let name = u16::try_from(rest.n2()?).ok()?;
                let length = rest.n4()?;
                if of_methods && pool.text(name) == Some("Code") {
                    methods.push(code_of(rest, length)?);
                }
                rest.skip(length)?;
            }
        }
    }
    for _ in 0..rest.n2()? {
        rest.skip(2)?;
        let length = rest.n4()?;
        rest.skip(length)?;
    }
    (rest.at == pool.data.len()).then_some(())
}

/// The code in an attribute of `length` bytes, as far as the file has it.
fn code_of(mut rest: Rest<'_>, length: usize) -> Option<Method<'_>> {
    // The most places of its stack, and the most variables.
    rest.skip(4)?;
    let size = rest.n4()?;
    if !(1..=MOST_CODE).contains(&size) || size + 12 > length {
        return None;
    }
    let code = rest.up_to(size);
    let table = 8 * rest.n2().unwrap_or(0);
    if size + 12 + table > length {
        return None;
    }
    Some(Method {
        code,
        handlers: rest.up_to(table),
    })
}

/// Where a method holds a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    /// On the stack, so many places below its top
    Stack(usize),
    /// In the variable with this number
    Variable(u16),
}

/// Where a value comes from, seen from behind an instruction.
enum Origin {
    /// It was held there before the instruction
    Before(Held),
    /// The instruction puts this text there
    Text(u16),
    /// The instruction puts something there that is no text of the file
    Other,
}

/// The kinds of values in variables have their numbers by the order of the
/// instructions that work with them: `int`, `long`, `float`, `double`, and
/// objects. A `long` and a `double` take two variables.
const TWO_PLACES: [u8; 2] = [1, 3];
/// See [`TWO_PLACES`].
const OBJECT: u8 = 4;

/// The instructions of one method.
struct Code<'a> {
    pool: &'a Pool<'a>,
    bytes: &'a [u8],
    /// Where each instruction begins
    starts: Vec<usize>,
    /// From where the method jumps to a place
    jumps: BTreeMap<usize, Vec<usize>>,
    /// Where its work goes on after an exception
    handlers: BTreeSet<usize>,
}

impl Code<'_> {
    fn n1(&self, at: usize) -> Option<u8> {
        self.bytes.get(at).copied()
    }

    fn n2(&self, at: usize) -> Option<u16> {
        ORDER.u16(self.bytes, at)
    }

    fn n4(&self, at: usize) -> Option<i32> {
        ORDER.u32(self.bytes, at).map(u32::cast_signed)
    }

    /// How many bytes the instruction at `at` takes.
    fn width(&self, at: usize) -> Option<usize> {
        let number = self.n1(at)?;
        // The numbers of a switch begin at the next place that four divides.
        let numbers = (at / 4 + 1) * 4;
        let list = match number {
            // It stands in front of another instruction, and makes its number
            // of a variable longer.
            WIDE => {
                return match self.n1(at + 1)? {
                    IINC => Some(6),
                    0x15..=0x19 | 0x36..=0x3A | RET => Some(4),
                    _ => None,
                }
            }
            TABLE_SWITCH => {
                let (low, high) = (self.n4(numbers + 4)?, self.n4(numbers + 8)?);
                let count = i64::from(high) - i64::from(low) + 1;
                usize::try_from(count).ok()?.checked_mul(4)?.checked_add(12)
            }
            LOOKUP_SWITCH => {
                let count = usize::try_from(self.n4(numbers + 4)?).ok()?;
                count.checked_mul(8)?.checked_add(8)
            }
            _ => return digit(WIDTHS, number).filter(|width| *width > 0),
        };
        (numbers - at).checked_add(list?)
    }

    /// Find where the instructions begin. `None` when one is none that
    /// exists, or does not fit into the code.
    fn walk(&mut self) -> Option<()> {
        let mut at = 0usize;
        while at < self.bytes.len() {
            let end = at.checked_add(self.width(at)?)?;
            self.bytes.get(at..end)?;
            self.starts.push(at);
            at = end;
        }
        Some(())
    }

    /// The places to which the instruction at `at` may jump.
    fn targets(&self, at: usize) -> Vec<usize> {
        let to = |offset: Option<i32>| {
            let offset = isize::try_from(offset?).ok()?;
            at.checked_add_signed(offset)
        };
        let numbers = (at / 4 + 1) * 4;
        // A switch: where it goes when nothing fits, and a list.
        let list = |first: usize, step: usize| {
            let end = at.saturating_add(self.width(at).unwrap_or(0));
            std::iter::once(numbers)
                .chain((numbers + first..end).step_by(step))
                .filter_map(|place| to(self.n4(place)))
                .collect()
        };
        match self.n1(at) {
            Some(IF..=JSR | IF_NULL | IF_NOT_NULL) => {
                let offset = self.n2(at + 1).map(u16::cast_signed);
                to(offset.map(i32::from)).into_iter().collect()
            }
            Some(GOTO_WIDE | JSR_WIDE) => to(self.n4(at + 1)).into_iter().collect(),
            Some(TABLE_SWITCH) => list(12, 4),
            Some(LOOKUP_SWITCH) => list(12, 8),
            _ => Vec::new(),
        }
    }

    /// Find every way through the method.
    fn find_ways(&mut self) {
        for index in 0..self.starts.len() {
            let Some(at) = self.starts.get(index).copied() else {
                break;
            };
            for place in self.targets(at) {
                self.jumps.entry(place).or_default().push(at);
            }
        }
    }

    /// How many places of the stack the instruction at `at` takes, and how
    /// many it gives.
    fn effect(&self, at: usize) -> Option<(usize, usize)> {
        let number = match self.n1(at)? {
            WIDE => self.n1(at + 1)?,
            number => number,
        };
        if number == NEW_ARRAYS {
            return Some((usize::from(self.n1(at + 3)?), 1));
        }
        if !(GET_STATIC..=INVOKE_DYNAMIC).contains(&number) {
            return Some((digit(TAKES, number)?, digit(GIVES, number)?));
        }
        let kind = self.pool.kind(self.n2(at + 1)?)?;
        if number >= INVOKE_VIRTUAL {
            let (takes, gives) = places(kind)?;
            // A method of an object takes the object as well.
            let object = !matches!(number, INVOKE_STATIC | INVOKE_DYNAMIC);
            return Some((takes.saturating_add(usize::from(object)), gives));
        }
        let (size, _) = place(kind)?;
        Some(match number {
            GET_STATIC => (0, size),
            PUT_STATIC => (size, 0),
            GET_FIELD => (1, size),
            PUT_FIELD => (size + 1, 0),
            _ => return None,
        })
    }

    /// The variable that an instruction reads or writes: the kind of its
    /// value, its number, and whether it is written.
    fn variable(&self, at: usize) -> Option<(u8, u16, bool)> {
        let (number, named) = match self.n1(at)? {
            WIDE => (self.n1(at + 1)?, self.n2(at + 2)),
            number => (number, self.n1(at + 1).map(u16::from)),
        };
        // The short forms hold the kind and one of four variables.
        let short = |from: u8| ((number - from) / 4, u16::from((number - from) % 4));
        Some(match number {
            0x15..=0x19 => (number - 0x15, named?, false),
            0x1A..=0x2D => (short(0x1A).0, short(0x1A).1, false),
            0x36..=0x3A => (number - 0x36, named?, true),
            0x3B..=0x4E => (short(0x3B).0, short(0x3B).1, true),
            _ => return None,
        })
    }

    /// Where the value comes from that is held behind the instruction at
    /// `at`.
    fn origin(&self, at: usize, held: Held) -> Origin {
        let variable = self.variable(at);
        let depth = match (held, variable) {
            (Held::Stack(depth), _) => depth,
            (Held::Variable(number), Some((kind, written, true))) => {
                if kind == OBJECT && written == number {
                    return Origin::Before(Held::Stack(0));
                }
                let two = TWO_PLACES.contains(&kind) && written.checked_add(1) == Some(number);
                if written == number || two {
                    return Origin::Other;
                }
                return Origin::Before(held);
            }
            (Held::Variable(_), _) => return Origin::Before(held),
        };
        let Some((takes, gives)) = self.effect(at) else {
            return Origin::Other;
        };
        if depth >= gives {
            return Origin::Before(Held::Stack((depth - gives).saturating_add(takes)));
        }
        let text = match self.n1(at) {
            Some(LDC) => self.n1(at + 1).map(u16::from),
            Some(LDC_WIDE) => self.n2(at + 1),
            // The copies stand above the values that they are made of.
            Some(DUP..=DUP2_X2) => return Origin::Before(Held::Stack(depth % takes.max(1))),
            Some(SWAP) => return Origin::Before(Held::Stack(1 - depth.min(1))),
            Some(CHECK_CAST) => return Origin::Before(held),
            _ => None,
        };
        match (text.map(|index| self.pool.at(index)), variable) {
            (Some(Constant::String(text)), _) => Origin::Text(text),
            (_, Some((OBJECT, number, false))) => Origin::Before(Held::Variable(number)),
            _ => Origin::Other,
        }
    }

    /// The texts that a call at `call` may be given at this place of the
    /// stack, by their numbers, and whether it may be given something else.
    /// `None` when that took too long.
    fn texts(&self, call: usize, depth: usize, work: &mut Work) -> Option<(BTreeSet<u16>, bool)> {
        let mut open = vec![(call, Held::Stack(depth))];
        let mut seen = BTreeSet::new();
        let mut texts = BTreeSet::new();
        let mut other = false;
        let mut steps = 0;
        while let Some((at, held)) = open.pop() {
            work.take(1)?;
            if !seen.insert((at, held)) {
                continue;
            }
            // At the beginning stand the arguments of the method. Behind an
            // exception a variable may hold what it held at any place before.
            other |= at == 0 || self.handlers.contains(&at);
            let index = self.starts.partition_point(|start| *start < at);
            let before = index
                .checked_sub(1)
                .and_then(|index| self.starts.get(index))
                .copied();
            let number = before.and_then(|before| match self.n1(before) {
                Some(WIDE) => self.n1(before + 1),
                number => number,
            });
            let mut from = Vec::new();
            match number {
                // What a subroutine of an old class changes is not followed.
                Some(JSR | JSR_WIDE) => other = true,
                Some(GOTO | GOTO_WIDE | RET..=RETURN | ATHROW) => {}
                _ => from.extend(before),
            }
            if let Some(jumps) = self.jumps.get(&at) {
                work.take(jumps.len())?;
                from.extend(jumps);
            }
            for place in from {
                steps += 1;
                if steps > MOST_STEPS {
                    return None;
                }
                match self.origin(place, held) {
                    Origin::Before(held) => open.push((place, held)),
                    Origin::Text(text) => {
                        texts.insert(text);
                    }
                    Origin::Other => other = true,
                }
            }
        }
        Some((texts, other))
    }
}

/// A call that takes the name of an algorithm.
struct Takes<'a> {
    class: &'a str,
    name: &'a str,
    call: Call,
    /// How many places below the top of the stack the name stands
    depth: usize,
}

/// What the constants name: classes, and methods that stand for one algorithm.
/// Returns the calls that take the name of one.
fn constants<'a>(pool: &Pool<'a>, out: &mut Tables) -> BTreeMap<u16, Takes<'a>> {
    let own = ORDER
        .u16(pool.data, pool.end + 2)
        .and_then(|index| pool.class(index));
    let mut calls = BTreeMap::new();
    // Classes whose constructor is only called without an argument
    let mut plain: BTreeMap<&str, bool> = BTreeMap::new();
    for (index, constant) in (0..=u16::MAX).zip(&pool.constants) {
        if let (Constant::Method(..), Some((class, "<init>"))) = (constant, pool.method(index)) {
            *plain.entry(class).or_insert(true) &= pool.kind(index) == Some("()V");
        }
    }
    for (index, constant) in (0..=u16::MAX).zip(&pool.constants) {
        match *constant {
            Constant::Class(name) => match pool.text(name) {
                Some(name) if Some(name) == own => out.own_class(name),
                Some(name) => {
                    let plain = plain.get(name).copied().unwrap_or(false);
                    out.java_class(name, own, plain);
                }
                None => {}
            },
            // A method that is only handed on is given its name by others.
            Constant::Handle(method) => {
                if let Some((class, name)) = pool.method(method) {
                    if known::java_call(class, name) == Some(Call::Named) {
                        out.at_run_time(class, name);
                    }
                }
            }
            Constant::Method(..) => {
                let Some((class, name)) = pool.method(index) else {
                    continue;
                };
                match known::java_call(class, name) {
                    Some(Call::Is(algorithm)) => out.call(class, name, algorithm),
                    Some(call) => {
                        let takes = pool.kind(index).and_then(places);
                        let last = takes.and_then(|(takes, _)| takes.checked_sub(1));
                        let Some(first) = last else {
                            continue;
                        };
                        // For a key made from bytes, the name is the last
                        // argument.
                        let depth = if name == "<init>" { 0 } else { first };
                        calls.insert(
                            index,
                            Takes {
                                class,
                                name,
                                call,
                                depth,
                            },
                        );
                    }
                    None => custom(class, name, out),
                }
            }
            _ => {}
        }
    }
    calls
}

/// A method from the list of the user.
fn custom(class: &str, name: &str, out: &mut Tables) {
    if out.custom.candidate(name) && class.len() <= 128 {
        let method = format!("{}.{}", class.replace('/', "."), name);
        if !out.custom_function(How::Called, &method) {
            out.custom_function(How::Called, &super::called(class, name));
        }
    }
}

/// Read one class file.
pub(super) fn read(part: &mut Part<'_>, out: &mut Tables) -> Result<()> {
    out.kind = "Java class".to_string();
    if part.size() > out.most_bytes {
        out.too_long();
        return Ok(());
    }
    let Some(data) = part.bytes(0, part.size())? else {
        out.damaged("it is shorter than its size");
        return Ok(());
    };
    // The form is looked at first: whatever a class names, that it was cut
    // off is said.
    let Some(pool) = Pool::read(&data) else {
        out.damaged("its table of constants is cut off or damaged");
        return Ok(());
    };
    let mut methods = Vec::new();
    if behind(&pool, &mut methods).is_none() {
        out.damaged("it does not end where it says");
    }
    // Most classes have none of the names.
    if out.custom.is_empty() && !known::may_name_cryptography(&data) {
        return Ok(());
    }
    let calls = constants(&pool, out);
    if calls.is_empty() {
        return Ok(());
    }
    let mut work = Work::for_bytes(data.len());
    let mut given = BTreeSet::new();
    let mut at_run_time = false;
    for method in &methods {
        let mut code = Code {
            pool: &pool,
            bytes: method.code,
            starts: Vec::new(),
            jumps: BTreeMap::new(),
            handlers: method
                .handlers
                .as_chunks::<8>()
                .0
                .iter()
                .filter_map(|entry| ORDER.u16(entry, 4))
                .map(usize::from)
                .collect(),
        };
        if code.walk().is_none() {
            out.damaged("an instruction of a method is cut off or unknown");
        }
        let seen: Vec<(usize, &Takes<'_>)> = code
            .starts
            .iter()
            .filter(|at| matches!(code.n1(**at), Some(INVOKE_VIRTUAL..=INVOKE_INTERFACE)))
            .filter_map(|at| Some((*at, calls.get(&code.n2(*at + 1)?)?)))
            .collect();
        if seen.is_empty() {
            continue;
        }
        code.find_ways();
        for (at, takes) in seen {
            let Some((texts, other)) = code.texts(at, takes.depth, &mut work) else {
                out.too_long();
                if work.exhausted {
                    return Ok(());
                }
                continue;
            };
            for index in texts {
                given.insert(index);
                match pool.text(index) {
                    Some(text) => out.named(takes.class, takes.name, text),
                    None => out.damaged("a text that a call is given cannot be read"),
                }
            }
            if other && takes.call == Call::Named {
                at_run_time = true;
                out.at_run_time(takes.class, takes.name);
            }
        }
    }
    // Names that a call may be given while the program runs.
    if at_run_time {
        for constant in &pool.constants {
            let Constant::String(index) = *constant else {
                continue;
            };
            if let Some(text) = pool.text(index).filter(|text| known::is_name_of_java(text)) {
                if !given.contains(&index) {
                    out.only_named(text);
                }
            }
        }
    }
    Ok(())
}
