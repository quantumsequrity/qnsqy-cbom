//! Mach-O: the programs of macOS, iOS and NeXTSTEP, for one processor or for
//! several in one file.

use super::part::{name_in, Order, Part};
use super::{Tables, MOST_LIBRARIES, MOST_NAME};
use crate::error::Result;

const SEGMENT: u32 = 1;
const SYMBOLS: u32 = 2;
const SEGMENT_WIDE: u32 = 0x19;
/// Load a library: as usual, when first used, before the program was linked,
/// if it is there, handed on, and the other way round.
const LIBRARIES: &[u32] = &[0x0C, 0x10, 0x20, 0x8000_0018, 0x8000_001F, 0x8000_0023];
/// The name that a library gives itself.
const OWN_NAME: u32 = 0x0D;
/// The most commands of a header.
const MOST_COMMANDS: u32 = 10_000;
/// The most programs in one file. A Java class starts with the same four
/// bytes, and the number that follows is 45 or more there.
const MOST_PROGRAMS: u32 = 44;

const MACHINES: &[(u32, &str)] = &[
    (1, "VAX"),
    (6, "Motorola 68000"),
    (7, "Intel 386"),
    (8, "MIPS"),
    (10, "Motorola 98000"),
    (11, "PA-RISC"),
    (12, "ARM"),
    (13, "Motorola 88000"),
    (14, "SPARC"),
    (15, "Intel 860"),
    (18, "PowerPC"),
    (0x0100_0007, "x86-64"),
    (0x0100_000C, "ARM 64"),
    (0x0200_000C, "ARM 64 with 32-bit places"),
    (0x0100_0012, "PowerPC 64"),
];

/// The byte order and the width of a program, by its first four bytes.
fn shape(head: &[u8]) -> Option<(Order, bool)> {
    match head.get(..4)? {
        [0xFE, 0xED, 0xFA, 0xCE] => Some((Order::Big, false)),
        [0xCE, 0xFA, 0xED, 0xFE] => Some((Order::Little, false)),
        [0xFE, 0xED, 0xFA, 0xCF] => Some((Order::Big, true)),
        [0xCF, 0xFA, 0xED, 0xFE] => Some((Order::Little, true)),
        _ => None,
    }
}

/// Whether a file starts like a program for one processor.
pub(super) fn is(head: &[u8]) -> bool {
    shape(head).is_some()
}

/// Whether a file starts like several programs in one, and not like a Java
/// class.
pub(super) fn is_several(head: &[u8]) -> bool {
    matches!(head.get(..4), Some([0xCA, 0xFE, 0xBA, 0xBE | 0xBF]))
        && Order::Big
            .u32(head, 4)
            .is_some_and(|count| (1..=MOST_PROGRAMS).contains(&count))
}

/// The places and sizes of the programs in one file.
pub(super) fn several(part: &mut Part<'_>, out: &mut Tables) -> Result<Vec<(u64, u64)>> {
    let head = part.up_to(0, 8)?;
    let wide = head.get(3) == Some(&0xBF);
    let count = Order::Big.u32(&head, 4).unwrap_or(0);
    if count > MOST_PROGRAMS {
        out.too_long();
    }
    let count = count.min(MOST_PROGRAMS);
    let entry: usize = if wide { 32 } else { 20 };
    let Some(table) = part.bytes(8, u64::from(count) * entry as u64)? else {
        out.damaged("its table of programs is cut off");
        return Ok(Vec::new());
    };
    let mut places = Vec::new();
    for data in table.chunks_exact(entry) {
        let size = if wide { 8 } else { 4 };
        let (Some(offset), Some(length)) = (
            Order::Big.number(data, 8, size),
            Order::Big.number(data, 8 + size, size),
        ) else {
            continue;
        };
        if offset
            .checked_add(length)
            .is_none_or(|end| end > part.size())
        {
            out.damaged("one of its programs is not in the file");
        }
        places.push((offset, length));
    }
    // Several entries for one place are read once.
    places.sort_unstable();
    places.dedup_by_key(|(offset, _)| *offset);
    Ok(places)
}

/// A part of the program that is encrypted, for 32 and for 64 bits
/// (`LC_ENCRYPTION_INFO` and `LC_ENCRYPTION_INFO_64` of `mach-o/loader.h`).
const ENCRYPTED: [u32; 2] = [0x21, 0x2C];

/// The system that a program was made for, where its header names one
/// (`LC_VERSION_MIN_*` and `LC_BUILD_VERSION` of `mach-o/loader.h`).
fn system(order: Order, kind: u32, command: &[u8]) -> Option<&'static str> {
    match kind {
        0x25 => Some("iOS"),
        0x2F => Some("tvOS"),
        0x30 => Some("watchOS"),
        0x32 => match order.u32(command, 8)? {
            2 | 7 => Some("iOS"),
            3 | 8 => Some("tvOS"),
            4 | 9 => Some("watchOS"),
            _ => None,
        },
        _ => None,
    }
}

/// Read the program for one processor.
pub(super) fn read(part: &mut Part<'_>, out: &mut Tables) -> Result<()> {
    let head = part.up_to(0, 32)?;
    let Some((order, wide)) = shape(&head) else {
        out.damaged("one of its programs has no header");
        return Ok(());
    };
    let field = |at: usize| order.u32(&head, at).unwrap_or(0);
    let machine = field(4);
    let processor = MACHINES
        .iter()
        .find(|(number, _)| *number == machine)
        .map_or_else(
            || format!("processor number {machine}"),
            |(_, name)| (*name).to_string(),
        );
    out.kind = format!("macOS, {processor}, {} bits", if wide { 64 } else { 32 });
    let (count, size) = (field(16), u64::from(field(20)));
    let start = if wide { 32 } else { 28 };
    if size > out.most_bytes || count > MOST_COMMANDS {
        out.damaged("its header states more commands than a program has");
        return Ok(());
    }
    let commands = part.up_to(start, size)?;
    if (commands.len() as u64) < size {
        out.damaged("its table of commands is cut off");
    }
    let mut at = 0usize;
    for _ in 0..count {
        let (Some(kind), Some(length)) = (
            order.u32(&commands, at),
            order.u32(&commands, at.saturating_add(4)),
        ) else {
            break;
        };
        let length = usize::try_from(length).unwrap_or(0);
        let end = at.saturating_add(length);
        let Some(command) = commands.get(at..end).filter(|command| command.len() >= 8) else {
            out.damaged("a command of its header has no size");
            break;
        };
        if LIBRARIES.contains(&kind) || kind == OWN_NAME {
            let name = order
                .u32(command, 8)
                .and_then(|at| usize::try_from(at).ok())
                .and_then(|at| {
                    // The name may fill the command without a zero byte.
                    let mut rest = command.get(at..)?.to_vec();
                    rest.push(0);
                    name_in(&rest, 0, MOST_NAME).map(str::to_string)
                });
            match name {
                Some(name) if kind == OWN_NAME => out.own_name(&name),
                Some(name) if out.linked < MOST_LIBRARIES => out.library(&name),
                Some(_) => out.too_long(),
                None => out.damaged("the name of a library is not in its header"),
            }
        } else if kind == SYMBOLS {
            symbols(part, order, wide, command, out)?;
        } else if ENCRYPTED.contains(&kind) {
            // Programs from the App Store: the code is encrypted, the tables
            // of the names are not.
            if order.u32(command, 16) != Some(0) {
                out.kind.push_str(", its code is encrypted");
                out.damaged("a part of it is encrypted");
            }
        } else if let Some(system) = system(order, kind, command) {
            out.kind = out.kind.replacen("macOS", system, 1);
        } else if kind == SEGMENT || kind == SEGMENT_WIDE {
            sections(order, kind == SEGMENT_WIDE, command, out);
        }
        at = end;
    }
    Ok(())
}

/// Where texts may stand: the sections without instructions.
fn sections(order: Order, wide: bool, command: &[u8], out: &mut Tables) {
    let (header, entry) = if wide { (72, 80) } else { (56, 68) };
    let (size_at, offset_at, flags_at) = if wide { (40, 48, 64) } else { (36, 40, 56) };
    for data in command.get(header..).unwrap_or(&[]).chunks_exact(entry) {
        let size = order
            .number(data, size_at, if wide { 8 } else { 4 })
            .unwrap_or(0);
        let offset = order.place(data, offset_at).unwrap_or(0);
        let flags = order.u32(data, flags_at).unwrap_or(0);
        // A section of zeros is not in the file.
        let empty = matches!(flags & 0xFF, 1 | 0x0C | 0x12);
        if flags & 0x8000_0400 == 0 && !empty && offset != 0 {
            out.data.push((offset, size));
        }
    }
}

fn symbols(
    part: &mut Part<'_>,
    order: Order,
    wide: bool,
    command: &[u8],
    out: &mut Tables,
) -> Result<()> {
    if out.symbols_read {
        out.damaged("it has more than one table of names");
        return Ok(());
    }
    out.symbols_read = true;
    let field = |at: usize| order.place(command, at).unwrap_or(0);
    let (offset, count, strings, strings_size) = (field(8), field(12), field(16), field(20));
    let entry: usize = if wide { 16 } else { 12 };
    let bytes = count.saturating_mul(entry as u64);
    if bytes > out.most_bytes || strings_size > out.most_bytes {
        out.too_long();
        return Ok(());
    }
    let (Some(table), Some(texts)) = (
        part.bytes(offset, bytes)?,
        part.bytes(strings, strings_size)?,
    ) else {
        out.damaged("its table of names is not in the file");
        return Ok(());
    };
    for data in table.chunks_exact(entry) {
        let (Some(name), Some(kind)) = (order.u32(data, 0), data.get(4)) else {
            continue;
        };
        // Entries for a debugger, and names that no other file sees.
        if kind & 0xE0 != 0 || kind & 1 == 0 {
            continue;
        }
        let name = usize::try_from(name)
            .ok()
            .filter(|at| *at != 0)
            .and_then(|at| name_in(&texts, at, MOST_NAME));
        // The compiler puts a line in front of every name of C.
        let Some(name) = name.and_then(|name| name.strip_prefix('_')) else {
            continue;
        };
        let value = order.number(data, 8, if wide { 8 } else { 4 }).unwrap_or(0);
        match kind & 0x0E {
            0 if value == 0 => out.import(name),
            0x0E => out.own(name),
            _ => {}
        }
    }
    Ok(())
}
