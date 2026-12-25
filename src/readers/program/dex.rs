//! Android programs (DEX): the calls in their code, the text that a call is
//! given (`Cipher.getInstance("DES/ECB/PKCS5Padding")`), and the classes of
//! cryptographic libraries that are in the file.
//!
//! The form is that of "Dalvik executable format" and "Dalvik bytecode
//! format" (source.android.com/docs/core/runtime). Every place and every
//! number is checked against the length of the file, and the whole work is
//! bounded by it.
//!
//! The text of a call is looked for backwards from the call, on every way by
//! which the function gets there. Where a way brings something else than a
//! text (an argument, a field, the result of another call), the algorithm is
//! chosen at run time, and that is said beside the texts.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::known::{self, Call};
use super::part::{Order, Part};
use super::{How, Tables, MOST_NAME};
use crate::error::Result;
use crate::parse::pem::find;

/// The size of the header, and the places of its fields.
const HEADER: usize = 0x70;
const FILE_SIZE: usize = 32;
const BYTE_ORDER: usize = 40;
const STRINGS: usize = 56;
const TYPES: usize = 64;
const METHODS: usize = 88;
const CLASSES: usize = 96;

/// How many units of 16 bits each instruction takes, by its number: the first
/// digit of its form in the table of the documentation.
const WIDTHS: &[u8; 256] = b"\
11231231231111111112322352232112\
21223331123332222222222222222211\
11112222222222222222222222222222\
22222222222222333331333331111111\
11111111111111112222222222222222\
22222222222222221111111111111111\
11111111111111112222222222222222\
22211111111111111111111111443322";

/// The most places looked at to find what one call is given.
pub(super) const MOST_STEPS: usize = 20_000;
/// The most programs in one file: a file of version 41 may hold several.
const MOST_PROGRAMS: usize = 1_000;

/// Whether a file is an Android program: its first eight bytes.
pub(super) fn is(head: &[u8]) -> bool {
    head.starts_with(b"dex\n")
        && head
            .get(4..7)
            .is_some_and(|version| version.iter().all(u8::is_ascii_digit))
        && head.get(7) == Some(&0)
}

/// Whether a file is one that the Android runtime keeps beside an app: VDEX,
/// which can hold the programs of the app whole, and ODEX of releases before
/// Android 5.
///
/// Sources: `runtime/vdex_file.h` of the Android runtime and "Configure ART"
/// for VDEX; `libdex/DexFile.h` of Dalvik for ODEX (`DEX_OPT_MAGIC`).
pub(super) fn is_kept(head: &[u8]) -> bool {
    head.starts_with(b"vdex") || head.starts_with(b"dey\n036\0")
}

/// The programs that stand whole in such a file, by place and size.
pub(super) fn kept(part: &mut Part<'_>, out: &mut Tables) -> Result<Vec<(u64, u64)>> {
    if part.size() > out.most_bytes {
        out.too_long();
        return Ok(Vec::new());
    }
    let Some(data) = part.bytes(0, part.size())? else {
        return Ok(Vec::new());
    };
    if data.starts_with(b"dey") {
        out.damaged("calls that were optimised do not name what they call");
    }
    // The runtime of Android 11 can keep them in a compact form, which is not
    // read (`libdexfile/dex/compact_dex_file.h`).
    if find(&data, b"cdex001\0").is_some() {
        out.damaged("a program in the compact form");
    }
    let mut programs = Vec::new();
    let mut at = 8;
    while let Some(next) = data.get(at..).and_then(|rest| find(rest, b"dex\n")) {
        let start = at + next;
        at = start + 4;
        let Some(rest) = data.get(start..).filter(|rest| is(rest)) else {
            continue;
        };
        let number = |at: usize| {
            let four = rest.get(at..at + 4)?.try_into().ok()?;
            Some(u32::from_le_bytes(four))
        };
        if number(BYTE_ORDER) != Some(0x1234_5678) {
            continue;
        }
        let size = number(FILE_SIZE).and_then(|size| usize::try_from(size).ok());
        let Some(size) = size.filter(|size| (HEADER..=rest.len()).contains(size)) else {
            out.damaged("a program in it is cut off");
            continue;
        };
        if programs.len() >= MOST_PROGRAMS {
            out.too_long();
            break;
        }
        programs.push((start as u64, size as u64));
        at = start + size;
    }
    Ok(programs)
}

/// A table of the header.
#[derive(Debug, Clone, Copy)]
struct Table {
    at: usize,
    count: usize,
    entry: usize,
}

impl Table {
    /// Where an entry stands.
    fn place(self, index: usize) -> Option<usize> {
        (index < self.count).then(|| self.at + index * self.entry)
    }
}

/// A number of up to five bytes, of which each has seven bits, and the place
/// behind it.
fn uleb(data: &[u8], mut at: usize) -> Option<(u32, usize)> {
    let mut value = 0;
    for shift in [0, 7, 14, 21, 28] {
        let byte = *data.get(at)?;
        at += 1;
        value |= u32::from(byte & 0x7F) << shift;
        if byte & 0x80 == 0 {
            return Some((value, at));
        }
    }
    None
}

/// What a call of a method says.
#[derive(Debug, Clone, Copy)]
enum Role<'a> {
    /// It takes the name of an algorithm
    Takes(&'a str, &'a str, Call),
    /// It stands for an algorithm, or its class does
    Other(&'a str, &'a str),
}

struct Dex<'a> {
    data: &'a [u8],
    order: Order,
    strings: Table,
    bad_reference: std::cell::Cell<bool>,
    types: Table,
    methods: Table,
    classes: Table,
    /// What the calls of each method say, for those that say something
    roles: HashMap<u16, Role<'a>>,
}

impl<'a> Dex<'a> {
    fn n16(&self, at: usize) -> Option<u16> {
        self.order.u16(self.data, at)
    }

    fn n32(&self, at: usize) -> Option<usize> {
        usize::try_from(self.order.u32(self.data, at)?).ok()
    }

    /// A text by its number.
    fn text(&self, index: usize) -> Option<&'a str> {
        let Some((_, start)) = self
            .strings
            .place(index)
            .and_then(|at| self.n32(at))
            .and_then(|at| uleb(self.data, at))
            .filter(|(_, start)| *start < self.data.len())
        else {
            self.bad_reference.set(true);
            return None;
        };
        let rest = self.data.get(start..)?;
        let end = rest.iter().take(MOST_NAME).position(|byte| *byte == 0)?;
        std::str::from_utf8(rest.get(..end)?).ok()
    }

    /// The name of a class by the number of its type, with `/`.
    fn class(&self, index: usize) -> Option<&'a str> {
        let Some(name) = self.types.place(index).and_then(|at| self.n32(at)) else {
            self.bad_reference.set(true);
            return None;
        };
        self.text(name)?.strip_prefix('L')?.strip_suffix(';')
    }

    /// Find the methods that this tool knows.
    fn find_roles(&mut self, out: &Tables) {
        let mut classes: HashMap<u16, Option<&'a str>> = HashMap::new();
        for index in 0..self.methods.count {
            let Some(at) = self.methods.place(index) else {
                break;
            };
            let (Ok(number), Some(class)) = (u16::try_from(index), self.n16(at)) else {
                // A call has room for 16 bits.
                break;
            };
            let Some(class) = *classes
                .entry(class)
                .or_insert_with(|| self.class(usize::from(class)))
            else {
                continue;
            };
            let known = known::java_class(class).is_some();
            if !known && !known::may_have_calls(class) && out.custom.is_empty() {
                continue;
            }
            let Some(name) = self.n32(at + 4).and_then(|name| self.text(name)) else {
                continue;
            };
            let role = match known::java_call(class, name) {
                Some(call @ (Call::Named | Call::MayName)) => Role::Takes(class, name, call),
                Some(Call::Is(_)) => Role::Other(class, name),
                None if known || out.custom.candidate(name) => Role::Other(class, name),
                None => continue,
            };
            self.roles.insert(number, role);
        }
    }
}

/// What an instruction does to a register, seen from behind it.
enum Effect {
    /// Nothing
    Keeps,
    /// Puts a text there
    Text(usize),
    /// Copies another register
    Copies(u16),
    /// Puts another register into the list that is there
    Adds(u16),
    /// Makes an empty list
    Empty,
    /// Makes a list of these registers
    List(Vec<u16>),
    /// Puts something there that is no text of the file
    Other,
}

/// The code of one function.
struct Code<'a> {
    data: &'a [u8],
    order: Order,
    /// Where its instructions begin, and how many units they take
    at: usize,
    size: usize,
    /// Where each instruction begins, in units
    starts: Vec<usize>,
    /// The jumps, by the instruction to which they go
    jumps: BTreeMap<usize, Vec<usize>>,
    /// Where the work goes on after an exception
    handlers: BTreeSet<usize>,
}

impl Code<'_> {
    fn unit(&self, at: usize) -> Option<u16> {
        (at < self.size)
            .then(|| self.order.u16(self.data, self.at + 2 * at))
            .flatten()
    }

    /// A number of 32 bits in two units, the low one first.
    fn pair(&self, at: usize) -> Option<u32> {
        let low = u32::from(self.unit(at)?);
        Some(low | u32::from(self.unit(at + 1)?) << 16)
    }

    /// The number of an instruction, and the byte beside it.
    fn instruction(&self, at: usize) -> Option<(u8, u8)> {
        let [low, high] = self.unit(at)?.to_le_bytes();
        Some((low, high))
    }

    /// How many units the instruction at `at` takes, or the table that
    /// stands there.
    fn width(&self, at: usize) -> Option<usize> {
        let count = |at: usize| self.unit(at).map(usize::from);
        Some(match self.unit(at)? {
            0x0100 => count(at + 1)? * 2 + 4,
            0x0200 => count(at + 1)? * 4 + 2,
            0x0300 => {
                let number = usize::try_from(self.pair(at + 2)?).ok()?;
                number.checked_mul(count(at + 1)?)?.checked_add(1)? / 2 + 4
            }
            unit => {
                let [number, _] = unit.to_le_bytes();
                usize::from(WIDTHS.get(usize::from(number))? - b'0')
            }
        })
    }

    /// The registers that a call or a new list is given.
    fn registers(&self, at: usize) -> Vec<u16> {
        let (Some((number, high)), Some(third)) = (self.instruction(at), self.unit(at + 2)) else {
            return Vec::new();
        };
        if matches!(number, 0x25 | 0x74..=0x78) {
            return (0..u16::from(high))
                .map(|step| third.saturating_add(step))
                .collect();
        }
        let four = |shift: u32| (third >> shift) & 0xF;
        let all = [four(0), four(4), four(8), four(12), u16::from(high & 0xF)];
        all.into_iter().take(usize::from(high >> 4)).collect()
    }

    /// Where a jump at `at` goes, and whether the next instruction is also
    /// one that follows.
    fn follow(&self, at: usize, budget: &mut Work) -> (Vec<usize>, bool) {
        let to = |distance: Option<i64>| {
            distance
                .and_then(|distance| i64::try_from(at).ok()?.checked_add(distance))
                .and_then(|place| usize::try_from(place).ok())
                .filter(|place| *place < self.size)
        };
        // Numbers with a sign, of 16 and of 32 bits.
        let short = |at: usize| {
            self.unit(at)
                .map(|unit| i64::from(i16::from_le_bytes(unit.to_le_bytes())))
        };
        let long = |at: usize| {
            self.pair(at)
                .map(|pair| i64::from(i32::from_le_bytes(pair.to_le_bytes())))
        };
        let Some((number, high)) = self.instruction(at) else {
            return (Vec::new(), false);
        };
        match number {
            0x0E..=0x11 | 0x27 => (Vec::new(), false),
            0x28 => {
                let distance = i64::from(i8::from_le_bytes([high]));
                (to(Some(distance)).into_iter().collect(), false)
            }
            0x29 => (to(short(at + 1)).into_iter().collect(), false),
            0x2A => (to(long(at + 1)).into_iter().collect(), false),
            0x32..=0x3D => (to(short(at + 1)).into_iter().collect(), true),
            0x2B | 0x2C => {
                let Some(table) = to(long(at + 1)) else {
                    return (Vec::new(), true);
                };
                let count = self.unit(table + 1).map_or(0, usize::from);
                let first = match self.unit(table) {
                    Some(0x0100) => table + 4,
                    Some(0x0200) => table + 2 + 2 * count,
                    _ => return (Vec::new(), true),
                };
                if budget.take(count).is_none() {
                    return (Vec::new(), true);
                }
                let places = (0..count).filter_map(|entry| to(long(first + 2 * entry)));
                (places.collect(), true)
            }
            _ => (Vec::new(), true),
        }
    }

    /// The register that an instruction writes, and whether it writes the
    /// next one too.
    fn written(&self, at: usize, number: u8, high: u8) -> Option<(u16, bool)> {
        let wide = matches!(
            number,
            0x04..=0x06
                | 0x0B
                | 0x16..=0x19
                | 0x45
                | 0x53
                | 0x61
                | 0x7D
                | 0x7E
                | 0x80
                | 0x81
                | 0x83
                | 0x86
                | 0x88
                | 0x89
                | 0x8B
                | 0x9B..=0xA5
                | 0xAB..=0xAF
                | 0xBB..=0xC5
                | 0xCB..=0xCF
        );
        let register = match number {
            0x01
            | 0x04
            | 0x07
            | 0x12
            | 0x20
            | 0x21
            | 0x23
            | 0x52..=0x58
            | 0x7B..=0x8F
            | 0xB0..=0xD7 => u16::from(high & 0xF),
            0x02
            | 0x05
            | 0x08
            | 0x0A..=0x0D
            | 0x13..=0x1C
            | 0x22
            | 0x2D..=0x31
            | 0x44..=0x4A
            | 0x60..=0x66
            | 0x90..=0xAF
            | 0xD8..=0xE2
            | 0xFE
            | 0xFF => u16::from(high),
            0x03 | 0x06 | 0x09 => self.unit(at + 1)?,
            _ => return None,
        };
        Some((register, wide))
    }

    /// What the instruction at `at` does to a register.
    fn effect(&self, at: usize, before: Option<usize>, register: u16) -> Effect {
        let Some((number, high)) = self.instruction(at) else {
            return Effect::Other;
        };
        // `aput-object`: the register is the list.
        if number == 0x4D {
            let list = self.unit(at + 1).map(|unit| unit & 0xFF);
            return if list == Some(register) {
                Effect::Adds(u16::from(high))
            } else {
                Effect::Keeps
            };
        }
        let Some((first, wide)) = self.written(at, number, high) else {
            return Effect::Keeps;
        };
        if wide && first.checked_add(1) == Some(register) {
            return Effect::Other;
        }
        if first != register {
            return Effect::Keeps;
        }
        let other = match number {
            0x07 => Some(Effect::Copies(u16::from(high >> 4))),
            0x08 => self.unit(at + 1).map(Effect::Copies),
            0x09 => self.unit(at + 2).map(Effect::Copies),
            0x1A => self
                .unit(at + 1)
                .map(|text| Effect::Text(usize::from(text))),
            0x1B => self
                .pair(at + 1)
                .and_then(|text| usize::try_from(text).ok())
                .map(Effect::Text),
            0x23 => Some(Effect::Empty),
            // The result of `filled-new-array`.
            0x0C => before
                .filter(|before| matches!(self.instruction(*before), Some((0x24 | 0x25, _))))
                .map(|before| Effect::List(self.registers(before))),
            _ => None,
        };
        other.unwrap_or(Effect::Other)
    }

    /// Find every way through the function. `false` when an instruction does
    /// not fit into it.
    fn trace(&mut self, budget: &mut Work) -> bool {
        let mut at = 0;
        while at < self.size {
            let Some(width) = self.width(at) else {
                return false;
            };
            self.starts.push(at);
            // A table is no instruction that is run.
            if !matches!(self.unit(at), Some(0x0100 | 0x0200 | 0x0300)) {
                let (places, _) = self.follow(at, budget);
                if budget.exhausted {
                    return false;
                }
                for place in places {
                    self.jumps.entry(place).or_default().push(at);
                }
            }
            at = at.saturating_add(width);
        }
        at == self.size
    }

    /// The texts that a register holds when the instruction at `call` is
    /// run, by their numbers, and whether it may hold something else.
    /// `None` when that took too long.
    fn texts(
        &self,
        call: usize,
        register: u16,
        budget: &mut Work,
    ) -> Option<(BTreeSet<usize>, bool)> {
        let mut open = vec![(call, register)];
        let mut seen = BTreeSet::new();
        let mut texts = BTreeSet::new();
        let mut other = false;
        let mut steps = 0;
        while let Some((at, register)) = open.pop() {
            budget.take(1)?;
            if !seen.insert((at, register)) {
                continue;
            }
            // Behind an exception every register may hold what it held at any
            // place before.
            other |= self.handlers.contains(&at);
            let index = self.starts.partition_point(|start| *start < at);
            let before = |back: usize| {
                index
                    .checked_sub(back)
                    .and_then(|index| self.starts.get(index))
                    .copied()
            };
            // At the beginning stand the arguments of the function.
            other |= index == 0;
            let mut from = before(1)
                .filter(|before| {
                    // A switch falls through. No need to expand its table again.
                    !matches!(
                        self.instruction(*before),
                        Some((0x0E..=0x11 | 0x27..=0x2A, _))
                    ) && !matches!(self.unit(*before), Some(0x0100 | 0x0200 | 0x0300))
                })
                .map(|place| (place, before(2)))
                .into_iter()
                .collect::<Vec<_>>();
            if let Some(jumps) = self.jumps.get(&at) {
                budget.take(jumps.len())?;
                from.extend(jumps.iter().map(|jump| (*jump, None)));
            }
            for (place, before) in from {
                steps += 1;
                if steps > MOST_STEPS {
                    return None;
                }
                match self.effect(place, before, register) {
                    Effect::Keeps => open.push((place, register)),
                    Effect::Text(text) => {
                        texts.insert(text);
                    }
                    Effect::Copies(source) => open.push((place, source)),
                    Effect::Adds(source) => {
                        open.push((place, source));
                        open.push((place, register));
                    }
                    Effect::List(sources) => {
                        budget.take(sources.len())?;
                        open.extend(sources.into_iter().map(|source| (place, source)));
                    }
                    Effect::Empty => {}
                    Effect::Other => other = true,
                }
            }
        }
        Some((texts, other))
    }
}

/// The work that one file may take, code and tables visited repeatedly
/// included.
pub(super) struct Work {
    left: usize,
    pub(super) exhausted: bool,
}

impl Work {
    /// What a file of so many bytes may take.
    pub(super) fn for_bytes(bytes: usize) -> Self {
        Self {
            left: bytes.saturating_mul(4).clamp(MOST_STEPS, 16_000_000),
            exhausted: false,
        }
    }

    pub(super) fn take(&mut self, count: usize) -> Option<()> {
        if count > self.left {
            self.exhausted = true;
            return None;
        }
        self.left -= count;
        Some(())
    }
}

/// What a reading has seen.
#[derive(Default)]
struct Seen {
    /// The functions that were read, by the place of their code
    codes: BTreeSet<usize>,
    /// The units of code and the entries of classes looked at
    work: usize,
    /// The texts that a call was given
    given: BTreeSet<usize>,
    /// Whether a call takes its algorithm at run time
    at_run_time: bool,
}

/// The library that a class belongs to: calls between its own classes say
/// nothing about the program.
fn library(class: &str) -> Option<&str> {
    ["castle/", "conscrypt/", "crypto/tink/"]
        .iter()
        .find_map(|name| class.get(..class.find(name)? + name.len()))
}

/// Read the code of one function of the class `own`.
fn code(
    dex: &Dex<'_>,
    at: usize,
    own: &str,
    seen: &mut Seen,
    budget: &mut Work,
    out: &mut Tables,
) -> Option<()> {
    let tries = usize::from(dex.n16(at.checked_add(6)?)?);
    let size = dex.n32(at.checked_add(12)?)?;
    let start = at.checked_add(16)?;
    let end = start.checked_add(size.checked_mul(2)?)?;
    dex.data.get(start..end)?;
    budget.take(size)?;
    seen.work = seen.work.saturating_add(size);
    let mut code = Code {
        data: dex.data,
        order: dex.order,
        at: start,
        size,
        starts: Vec::new(),
        jumps: BTreeMap::new(),
        handlers: BTreeSet::new(),
    };
    // Most functions have no call that is looked for.
    let mut calls = Vec::new();
    let mut place = 0;
    while place < size {
        let (number, _) = code.instruction(place)?;
        if matches!(number, 0x6E..=0x72 | 0x74..=0x78) {
            if let Some(role) = dex.roles.get(&code.unit(place + 1)?) {
                calls.push((place, number, *role));
            }
        }
        place = place.checked_add(code.width(place)?)?;
    }
    let mut traced = false;
    for (place, number, role) in calls {
        let (class, name, call) = match role {
            Role::Takes(class, name, call) => (class, name, call),
            Role::Other(class, name) => {
                other_call(class, name, own, out);
                continue;
            }
        };
        if !traced {
            traced = true;
            if !code.trace(budget) {
                return None;
            }
            code.handlers = handlers(dex, end + end % 4, tries, budget)?;
        }
        let registers = code.registers(place);
        let register = if name == "<init>" {
            // For a key made from bytes, the name is the last argument.
            registers.last()
        } else if matches!(number, 0x71 | 0x77) {
            registers.first()
        } else {
            registers.get(1)
        };
        let Some((texts, other)) = code.texts(place, *register?, budget) else {
            if budget.exhausted {
                return None;
            }
            out.too_long();
            continue;
        };
        for index in texts {
            seen.given.insert(index);
            match dex.text(index) {
                Some(text) => out.named(class, name, text),
                None => out.damaged("a text that a call is given is not in the file"),
            }
        }
        if other && call == Call::Named {
            seen.at_run_time = true;
            out.at_run_time(class, name);
        }
    }
    Some(())
}

/// A call that takes no name of an algorithm.
fn other_call(class: &str, name: &str, own: &str, out: &mut Tables) {
    if let Some(Call::Is(algorithm)) = known::java_call(class, name) {
        out.call(class, name, algorithm);
    } else if known::java_class(class).is_some() {
        if library(class).is_none() || library(class) != library(own) {
            out.java_class(class, Some(own), false);
        }
    } else if class.len() <= 128 {
        let method = format!("{}.{}", class.replace('/', "."), name);
        if !out.custom_function(How::Called, &method) {
            out.custom_function(How::Called, &super::called(class, name));
        }
    }
}

/// Where the work of a function goes on after an exception. The list stands
/// behind its instructions, at the next place that four divides.
fn handlers(dex: &Dex<'_>, at: usize, tries: usize, budget: &mut Work) -> Option<BTreeSet<usize>> {
    let mut places = BTreeSet::new();
    if tries == 0 {
        return Some(places);
    }
    let (count, mut at) = uleb(dex.data, at.checked_add(tries.checked_mul(8)?)?)?;
    budget.take(usize::try_from(count).ok()?)?;
    for _ in 0..count {
        // The number of kinds of exceptions has a sign: at zero and below, a
        // place for all others follows.
        let (kinds, behind) = uleb(dex.data, at)?;
        let bits = 7 * u32::try_from(behind - at).ok()?;
        at = behind;
        let negative = bits < 32 && kinds >> (bits - 1) & 1 == 1;
        let kinds = if negative {
            (kinds | u32::MAX << bits).wrapping_neg()
        } else {
            kinds
        };
        budget.take(usize::try_from(kinds).ok()?)?;
        for _ in 0..kinds {
            let (_, behind) = uleb(dex.data, at)?;
            let (place, behind) = uleb(dex.data, behind)?;
            places.insert(usize::try_from(place).ok()?);
            at = behind;
        }
        if negative || kinds == 0 {
            let (place, behind) = uleb(dex.data, at)?;
            places.insert(usize::try_from(place).ok()?);
            at = behind;
        }
    }
    Some(places)
}

/// Read the functions of one class.
fn methods(
    dex: &Dex<'_>,
    at: usize,
    own: &str,
    seen: &mut Seen,
    budget: &mut Work,
    out: &mut Tables,
) -> Option<()> {
    let mut at = at;
    let mut next = || {
        let (value, behind) = uleb(dex.data, at)?;
        at = behind;
        usize::try_from(value).ok()
    };
    let fields = next()?.checked_add(next()?)?;
    let count = next()?.checked_add(next()?)?;
    budget.take(fields)?;
    budget.take(count)?;
    for _ in 0..fields {
        seen.work += 1;
        next()?;
        next()?;
    }
    for _ in 0..count {
        seen.work += 1;
        next()?;
        next()?;
        let place = next()?;
        // The same code may stand for several functions.
        if place != 0 && seen.codes.insert(place) {
            if seen.work > dex.data.len() {
                out.damaged("its functions lie upon each other");
                return Some(());
            }
            if code(dex, place, own, seen, budget, out).is_none() {
                if budget.exhausted {
                    return None;
                }
                out.damaged("the code of a function is damaged");
            }
        }
    }
    Some(())
}

/// Read one program of the file, which begins at `start`. Returns its size.
fn program(data: &[u8], start: usize, budget: &mut Work, out: &mut Tables) -> Option<usize> {
    let head = data.get(start..start.checked_add(HEADER)?)?;
    if !is(head) {
        return None;
    }
    // The number 0x12345678, in the order of the file.
    let order = match Order::Little.u32(head, BYTE_ORDER)? {
        0x1234_5678 => Order::Little,
        0x7856_3412 => Order::Big,
        _ => return None,
    };
    let field = |at: usize| usize::try_from(order.u32(head, at)?).ok();
    let size = field(FILE_SIZE)?;
    if start.checked_add(size).is_none_or(|end| end > data.len()) {
        out.damaged("it is cut off");
    }
    let mut whole = true;
    let mut table = |place: usize, entry: usize| {
        let (count, at) = (field(place)?, field(place + 4)?);
        let room = data.len().saturating_sub(at) / entry;
        whole &= count <= room;
        Some(Table {
            at,
            count: count.min(room),
            entry,
        })
    };
    let mut dex = Dex {
        data,
        order,
        strings: table(STRINGS, 4)?,
        bad_reference: std::cell::Cell::new(false),
        types: table(TYPES, 4)?,
        methods: table(METHODS, 8)?,
        classes: table(CLASSES, 32)?,
        roles: HashMap::new(),
    };
    if !whole {
        out.damaged("a table of its header is not in the file");
    }
    budget.take(dex.methods.count.min(65_536))?;
    budget.take(dex.classes.count)?;
    dex.find_roles(out);
    let mut seen = Seen::default();
    for index in 0..dex.classes.count {
        let Some(at) = dex.classes.place(index) else {
            break;
        };
        let (Some(class), Some(place)) = (dex.n32(at), dex.n32(at + 24)) else {
            break;
        };
        let own = dex.class(class).unwrap_or_default();
        out.own_class(own);
        if place != 0
            && !dex.roles.is_empty()
            && methods(&dex, place, own, &mut seen, budget, out).is_none()
        {
            if budget.exhausted {
                return None;
            }
            out.damaged("the functions of a class are damaged");
        }
    }
    // Names that a call may be given while the program runs.
    if seen.at_run_time {
        budget.take(dex.strings.count)?;
        for index in 0..dex.strings.count {
            if let Some(text) = dex.text(index).filter(|text| known::is_name_of_java(text)) {
                if !seen.given.contains(&index) {
                    out.only_named(text);
                }
            }
        }
    }
    if dex.bad_reference.get() {
        out.damaged("a name or class reference lies outside its table or the file");
    }
    Some(size)
}

/// Read one Android program.
pub(super) fn read(part: &mut Part<'_>, out: &mut Tables) -> Result<()> {
    out.kind = "Android program (DEX)".to_string();
    if part.size() > out.most_bytes {
        out.too_long();
        return Ok(());
    }
    let Some(data) = part.bytes(0, part.size())? else {
        return Ok(());
    };
    let mut at = 0;
    let mut budget = Work::for_bytes(data.len());
    for _ in 0..MOST_PROGRAMS {
        let Some(size) = program(&data, at, &mut budget, out) else {
            if budget.exhausted {
                out.too_long();
                return Ok(());
            }
            out.damaged("its header is damaged");
            return Ok(());
        };
        // A file of version 41 holds several, one behind the other.
        at = at.saturating_add(size.max(HEADER));
        if !data.get(at..).is_some_and(is) {
            return Ok(());
        }
    }
    out.too_long();
    Ok(())
}
