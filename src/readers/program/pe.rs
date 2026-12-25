//! PE: the programs, libraries and drivers of Windows, in 32 and 64 bits,
//! with the classes that a program for .NET names. The older kinds of
//! Windows, DOS and OS/2 programs are told apart, no more.
//!
//! Read are the headers, the table of sections, the tables of what is
//! imported (at the start, and when first called), the names of what the
//! file offers itself, and of .NET the table of types from elsewhere.

use super::known;
use super::part::{name_in, Order, Part};
use super::{Tables, MOST_LIBRARIES, MOST_NAME, MOST_NAMES};
use crate::error::Result;

const ORDER: Order = Order::Little;
/// The section holds instructions.
const FLAG_CODE: u32 = 0x2000_0020;
/// More sections than this no loader takes.
const MOST_SECTIONS: u16 = 2048;

const EXPORTS: usize = 0;
const IMPORTS: usize = 1;
const DELAYED: usize = 13;
const DOTNET: usize = 14;

const MACHINES: &[(u16, &str)] = &[
    (0x014C, "Intel 386"),
    (0x0162, "MIPS R3000"),
    (0x0166, "MIPS R4000"),
    (0x0168, "MIPS R10000"),
    (0x0169, "MIPS"),
    (0x0184, "Alpha"),
    (0x01A2, "SuperH 3"),
    (0x01A6, "SuperH 4"),
    (0x01C0, "ARM"),
    (0x01C2, "ARM"),
    (0x01C4, "ARM"),
    (0x01F0, "PowerPC"),
    (0x01F1, "PowerPC"),
    (0x0200, "Itanium"),
    (0x0266, "MIPS16"),
    (0x0284, "Alpha 64"),
    (0x0366, "MIPS"),
    (0x5064, "RISC-V 64"),
    (0x6264, "LoongArch 64"),
    (0x8664, "x86-64"),
    (0xA641, "ARM 64"),
    (0xAA64, "ARM 64"),
];

/// What stands behind the two letters `MZ`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// A program that this reader takes apart, with the place of its header
    Portable(u64),
    /// An older one, with the words for it
    Older(&'static str),
}

/// What kind of program a file is that starts with `MZ`; `None` when it does
/// not, and for a font of old Windows, which has the form of a program.
pub(super) fn kind(part: &mut Part<'_>, head: &[u8]) -> Result<Option<Kind>> {
    if !(head.starts_with(b"MZ") || head.starts_with(b"ZM")) || head.len() < 0x40 {
        return Ok(None);
    }
    // The place where a DOS program keeps its table of places, and the
    // number of its blocks: a text that starts with these letters has
    // neither.
    let field = |at: usize| ORDER.u16(head, at).unwrap_or(0);
    let at = ORDER.place(head, 0x3C).unwrap_or(0);
    let mark = part.entry(at, 4)?.unwrap_or_default();
    if mark == *b"PE\0\0" {
        return Ok(Some(Kind::Portable(at)));
    }
    let new = |mark: &[u8]| at >= 0x40 && mark.len() == 4;
    if new(&mark) && mark.starts_with(b"NE") {
        // How many segments it has. Without one it holds no code: a font, or
        // pictures.
        let segments = part.entry(at.saturating_add(0x1C), 2)?;
        if segments.is_some_and(|count| count == [0, 0]) {
            return Ok(None);
        }
    }
    Ok(match mark.get(..2) {
        Some(b"NE") if new(&mark) => Some(Kind::Older("16-bit Windows or OS/2 program (NE)")),
        Some(b"LE") if new(&mark) => Some(Kind::Older("Windows 9x driver or DOS program (LE)")),
        Some(b"LX") if new(&mark) => Some(Kind::Older("OS/2 program (LX)")),
        _ => (field(4) > 0 && field(2) < 512 && field(8) >= 2)
            .then_some(Kind::Older("DOS program (MZ)")),
    })
}

#[derive(Debug, Clone, Copy)]
struct Section {
    address: u64,
    size: u64,
    offset: u64,
    stored: u64,
}

struct Image {
    sections: Vec<Section>,
    headers: u64,
    base: u64,
    wide: bool,
}

impl Image {
    /// Where an address of the running program lies in the file.
    fn place(&self, address: u64) -> Option<u64> {
        if address < self.headers {
            return Some(address);
        }
        self.sections.iter().find_map(|section| {
            let inside = address.checked_sub(section.address)?;
            (inside < section.size.max(section.stored) && inside < section.stored)
                .then(|| section.offset.saturating_add(inside))
        })
    }
}

/// Read one program whose header is at `at`.
pub(super) fn read(part: &mut Part<'_>, at: u64, out: &mut Tables) -> Result<()> {
    let Some(header) = part.entry(at, 24)? else {
        out.damaged("its header is cut off");
        return Ok(());
    };
    let machine = ORDER.u16(&header, 4).unwrap_or(0);
    let count = ORDER.u16(&header, 6).unwrap_or(0);
    let optional = ORDER.u16(&header, 20).unwrap_or(0);
    let processor = MACHINES
        .iter()
        .find(|(number, _)| *number == machine)
        .map_or_else(
            || format!("processor number {machine}"),
            |(_, name)| (*name).to_string(),
        );
    let fields = part.up_to(at.saturating_add(24), u64::from(optional))?;
    let wide = match ORDER.u16(&fields, 0) {
        Some(0x010B) => false,
        Some(0x020B) => true,
        _ => {
            out.kind = format!("Windows, {processor}");
            out.damaged("its header names no kind of Windows program");
            return Ok(());
        }
    };
    out.kind = format!("Windows, {processor}, {} bits", if wide { 64 } else { 32 });
    let count = if count > MOST_SECTIONS {
        out.damaged("it states more sections than a program has");
        MOST_SECTIONS
    } else {
        count
    };
    let table_at = at.saturating_add(24).saturating_add(u64::from(optional));
    let table = part.up_to(table_at, u64::from(count) * 40)?;
    if table.len() < usize::from(count) * 40 {
        out.damaged("its table of sections is cut off");
    }
    let mut image = Image {
        sections: Vec::new(),
        headers: ORDER.place(&fields, 60).unwrap_or(0),
        base: if wide {
            ORDER.number(&fields, 24, 8)
        } else {
            ORDER.place(&fields, 28)
        }
        .unwrap_or(0),
        wide,
    };
    // How many sections hold code, and how many of them are in the file.
    let (mut code, mut code_stored) = (0u32, 0u32);
    for data in table.as_chunks::<40>().0 {
        let field = |at: usize| ORDER.place(data, at).unwrap_or(0);
        let section = Section {
            size: field(8),
            address: field(12),
            stored: field(16),
            offset: field(20),
        };
        image.sections.push(section);
        if ORDER.u32(data, 36).unwrap_or(0) & FLAG_CODE == 0 {
            out.data.push((section.offset, section.stored));
        } else {
            code += 1;
            code_stored += u32::from(section.stored > 0);
        }
    }
    if code > 0 && code_stored == 0 {
        // Data for a debugger: the program itself is another file.
        out.taken_apart = false;
        return Ok(());
    }

    let directories = if wide { 112 } else { 96 };
    let directory =
        |index: usize| -> u64 { ORDER.place(&fields, directories + index * 8).unwrap_or(0) };
    imports(part, &image, directory(IMPORTS), out)?;
    delayed(part, &image, directory(DELAYED), out)?;
    exports(part, &image, directory(EXPORTS), out)?;
    dotnet(part, &image, directory(DOTNET), out)
}

const NOT_IN_THE_FILE: &str = "its table of imports points outside the file";

/// The table of imports.
fn imports(part: &mut Part<'_>, image: &Image, address: u64, out: &mut Tables) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let Some(mut at) = image.place(address) else {
        out.damaged(NOT_IN_THE_FILE);
        return Ok(());
    };
    for _ in 0..MOST_LIBRARIES {
        let Some(entry) = part.entry(at, 20)? else {
            out.damaged(NOT_IN_THE_FILE);
            return Ok(());
        };
        let field = |at: usize| ORDER.place(&entry, at).unwrap_or(0);
        let (names, name, addresses) = (field(0), field(12), field(16));
        if name == 0 {
            return Ok(());
        }
        // Old linkers of Borland give the names in the table of addresses
        // only.
        let names = if names == 0 { addresses } else { names };
        library(part, image, name, names, 0, out)?;
        at = at.saturating_add(20);
    }
    out.too_long();
    Ok(())
}

/// The table of what is imported when it is first called.
fn delayed(part: &mut Part<'_>, image: &Image, address: u64, out: &mut Tables) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let Some(mut at) = image.place(address) else {
        out.damaged(NOT_IN_THE_FILE);
        return Ok(());
    };
    for _ in 0..MOST_LIBRARIES {
        let Some(entry) = part.entry(at, 32)? else {
            out.damaged(NOT_IN_THE_FILE);
            return Ok(());
        };
        let field = |at: usize| ORDER.place(&entry, at).unwrap_or(0);
        if field(4) == 0 {
            return Ok(());
        }
        // The first compilers with this table wrote addresses as they are in
        // memory; the lowest bit of the first field says which.
        let base = if field(0) & 1 == 1 { 0 } else { image.base };
        library(
            part,
            image,
            field(4).saturating_sub(base),
            field(16).saturating_sub(base),
            base,
            out,
        )?;
        at = at.saturating_add(32);
    }
    out.too_long();
    Ok(())
}

/// One library of a table of imports, with the functions taken from it.
fn library(
    part: &mut Part<'_>,
    image: &Image,
    name: u64,
    names: u64,
    base: u64,
    out: &mut Tables,
) -> Result<()> {
    let name = match image.place(name) {
        Some(place) => part.name(place, MOST_NAME)?,
        None => None,
    };
    let Some(name) = name else {
        out.damaged(NOT_IN_THE_FILE);
        return Ok(());
    };
    // Windows adds the ending to a name without one, also in this table.
    let name = if name.contains('.') {
        name
    } else {
        format!("{name}.dll")
    };
    // Some libraries do more than cryptography: such a one counts when one
    // of its functions for cryptography is called.
    let mut counts = known::only_with(&name).is_none();
    if names != 0 {
        let Some(mut at) = image.place(names) else {
            out.damaged(NOT_IN_THE_FILE);
            return Ok(());
        };
        let size = if image.wide { 8 } else { 4 };
        let by_number = 1u64 << (size * 8 - 1);
        loop {
            if out.names >= MOST_NAMES {
                out.too_long();
                break;
            }
            out.names += 1;
            let entry = part.entry(at, size)?;
            let Some(value) = entry.and_then(|entry| ORDER.number(&entry, 0, size)) else {
                out.damaged(NOT_IN_THE_FILE);
                break;
            };
            if value == 0 {
                break;
            }
            at = at.saturating_add(size as u64);
            if value & by_number != 0 {
                continue;
            }
            // Two bytes in front of the name are a hint for the loader.
            let place = image.place(value.saturating_sub(base));
            let function = match place {
                Some(place) => part.name(place.saturating_add(2), MOST_NAME)?,
                None => None,
            };
            let Some(function) = function else {
                out.damaged(NOT_IN_THE_FILE);
                break;
            };
            counts |= known::only_with(&name)
                .is_some_and(|starts| starts.iter().any(|start| function.starts_with(start)));
            out.import_from(&name, &function);
        }
    }
    if counts {
        out.library(&name);
    }
    Ok(())
}

/// The names of the functions that a library offers.
fn exports(part: &mut Part<'_>, image: &Image, address: u64, out: &mut Tables) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let table = match image.place(address) {
        Some(at) => part.entry(at, 40)?,
        None => None,
    };
    let Some(table) = table else {
        out.damaged("its table of functions is not in the file");
        return Ok(());
    };
    let count = ORDER.place(&table, 24).unwrap_or(0);
    let names = ORDER.place(&table, 32).unwrap_or(0);
    if count == 0 {
        return Ok(());
    }
    if count > MOST_NAMES {
        out.too_long();
        return Ok(());
    }
    let places = match image.place(names) {
        Some(at) => part.bytes(at, count * 4)?,
        None => None,
    };
    let Some(places) = places else {
        out.damaged("its table of functions is not in the file");
        return Ok(());
    };
    for data in places.as_chunks::<4>().0 {
        let place = ORDER
            .place(data, 0)
            .and_then(|address| image.place(address));
        let name = match place {
            Some(at) => part.name(at, MOST_NAME)?,
            None => None,
        };
        match name {
            Some(name) => out.own(&name),
            None => out.damaged("its table of functions points outside the file"),
        }
    }
    Ok(())
}

/// The classes from elsewhere that a program for .NET names.
fn dotnet(part: &mut Part<'_>, image: &Image, address: u64, out: &mut Tables) -> Result<()> {
    const DAMAGED: &str = "its tables for .NET are not in the file";
    if address == 0 {
        return Ok(());
    }
    let header = match image.place(address) {
        Some(at) => part.entry(at, 16)?,
        None => None,
    };
    let root = header
        .as_deref()
        .and_then(|header| ORDER.place(header, 8))
        .and_then(|address| image.place(address));
    let Some(root) = root else {
        out.damaged(DAMAGED);
        return Ok(());
    };
    out.kind.push_str(", .NET");
    let head = part.up_to(root, 4096)?;
    if !head.starts_with(b"BSJB") {
        out.damaged(DAMAGED);
        return Ok(());
    }
    // The version as a text, then the list of streams.
    let text = ORDER.u32(&head, 12).unwrap_or(0);
    let mut at = usize::try_from(text)
        .unwrap_or(usize::MAX)
        .saturating_add(16);
    let count = ORDER.u16(&head, at.saturating_add(2)).unwrap_or(0);
    at = at.saturating_add(4);
    let mut tables = None;
    let mut strings = None;
    for _ in 0..count.min(16) {
        let (Some(offset), Some(size)) = (
            ORDER.place(&head, at),
            ORDER.place(&head, at.saturating_add(4)),
        ) else {
            break;
        };
        let Some(name) = name_in(&head, at.saturating_add(8), 32) else {
            break;
        };
        let place = (root.saturating_add(offset), size);
        match name {
            "#~" | "#-" => tables = Some(place),
            "#Strings" => strings = Some(place),
            _ => {}
        }
        at = at.saturating_add(8 + (name.len() + 4) / 4 * 4);
    }
    let (Some((tables, tables_size)), Some((strings, strings_size))) = (tables, strings) else {
        out.damaged(DAMAGED);
        return Ok(());
    };
    if strings_size > out.most_bytes || tables_size > out.most_bytes {
        out.too_long();
        return Ok(());
    }
    let (Some(tables), Some(strings)) = (
        part.bytes(tables, tables_size)?,
        part.bytes(strings, strings_size)?,
    ) else {
        out.damaged(DAMAGED);
        return Ok(());
    };
    let types = types_from_elsewhere(&tables);
    let Some(types) = types else {
        out.damaged(DAMAGED);
        return Ok(());
    };
    for (space, name) in types {
        let text = |at: u64| {
            usize::try_from(at)
                .ok()
                .and_then(|at| name_in(&strings, at, MOST_NAME))
        };
        if let (Some(space), Some(name)) = (text(space), text(name)) {
            out.class(space, name);
        }
    }
    Ok(())
}

/// The places of the names of the types from elsewhere: of the name space
/// and of the type.
fn types_from_elsewhere(tables: &[u8]) -> Option<Vec<(u64, u64)>> {
    let widths = *tables.get(6)?;
    let present = ORDER.number(tables, 8, 8)?;
    let mut at = 24usize;
    let mut rows = [0u64; 64];
    for (table, count) in rows.iter_mut().enumerate() {
        if present >> table & 1 == 1 {
            *count = ORDER.place(tables, at)?;
            at += 4;
        }
    }
    // `#-` may hold one more number here.
    if widths & 0x40 != 0 {
        at += 4;
    }
    let of = |table: usize| rows.get(table).copied().unwrap_or(0);
    let string = if widths & 1 != 0 { 4 } else { 2 };
    let guid = if widths & 2 != 0 { 4 } else { 2 };
    let most = [0usize, 0x1A, 0x23, 1].iter().map(|t| of(*t)).max()?;
    let scope = if most < 1 << 14 { 2 } else { 4 };
    let modules = usize::try_from(of(0)).ok()?;
    at = at.checked_add(modules.checked_mul(2 + string + 3 * guid)?)?;
    let row = scope + 2 * string;
    let count = usize::try_from(of(1)).ok()?;
    let table = tables.get(at..at.checked_add(count.checked_mul(row)?)?)?;
    table
        .chunks_exact(row)
        .map(|data| {
            let name = ORDER.number(data, scope, string)?;
            let space = ORDER.number(data, scope + string, string)?;
            Some((space, name))
        })
        .collect()
}
