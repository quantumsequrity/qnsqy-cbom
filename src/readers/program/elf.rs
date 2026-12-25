//! ELF: the programs of Linux, of the BSD systems, of Solaris, and of most
//! devices, for every processor, in 32 and 64 bits and in both byte orders.
//!
//! Read are the header, the table of sections, the table of segments, the
//! names of the libraries, the two tables of symbols, and what a module of the
//! Linux kernel says about itself. A program whose
//! table of sections was cut off is read by its segments, as the loader of
//! the system does.

use super::part::{name_in, Order, Part};
use super::{module, Tables, MOST_LIBRARIES, MOST_NAME};
use crate::error::Result;

const SECTION_PROGRAM: u32 = 1;
const SECTION_SYMBOLS: u32 = 2;
const SECTION_DYNAMIC: u32 = 6;
/// The section takes no room in the file.
const SECTION_EMPTY: u32 = 8;
const SECTION_DYNAMIC_SYMBOLS: u32 = 11;
/// The section is in memory while the program runs.
const FLAG_LOADED: u64 = 2;
/// The section holds instructions.
const FLAG_CODE: u64 = 4;
/// The section is packed (`SHF_COMPRESSED`).
const FLAG_PACKED: u64 = 0x800;
const SEGMENT_LOAD: u32 = 1;
const SEGMENT_DYNAMIC: u32 = 2;
const TYPE_OBJECT: u16 = 1;
/// A copy of the memory of a program that ended by a fault.
const TYPE_MEMORY: u16 = 4;

const NEEDED: u64 = 1;
const HASH: u64 = 4;
const STRINGS: u64 = 5;
const SYMBOLS: u64 = 6;
const STRINGS_SIZE: u64 = 10;
/// The name that a library gives itself.
const OWN_NAME: u64 = 14;
const GNU_HASH: u64 = 0x6fff_fef5;

/// The most entries of a dynamic section, and the most segments.
const MOST_ENTRIES: u64 = 4096;

/// The processors by the number that the header gives.
const MACHINES: &[(u16, &str)] = &[
    (2, "SPARC"),
    (3, "Intel 386"),
    (4, "Motorola 68000"),
    (5, "Motorola 88000"),
    (6, "Intel 486"),
    (7, "Intel 860"),
    (8, "MIPS"),
    (9, "IBM System/370"),
    (10, "MIPS RS3000"),
    (15, "PA-RISC"),
    (18, "SPARC V8+"),
    (20, "PowerPC"),
    (21, "PowerPC 64"),
    (22, "IBM S/390"),
    (36, "V800"),
    (40, "ARM"),
    (41, "Alpha"),
    (42, "SuperH"),
    (43, "SPARC V9"),
    (50, "Itanium"),
    (62, "x86-64"),
    (75, "VAX"),
    (76, "CRIS"),
    (83, "AVR"),
    (88, "M32R"),
    (92, "OpenRISC"),
    (93, "ARC"),
    (94, "Xtensa"),
    (164, "Hexagon"),
    (183, "ARM 64"),
    (189, "MicroBlaze"),
    (243, "RISC-V"),
    (247, "BPF"),
    (258, "LoongArch"),
    (0x9026, "Alpha"),
    (0xA390, "IBM S/390"),
];

/// Whether a file starts like ELF.
pub(super) fn is(head: &[u8]) -> bool {
    head.starts_with(b"\x7FELF")
}

/// How the numbers of a file lie.
#[derive(Clone, Copy)]
struct Shape {
    order: Order,
    wide: bool,
}

impl Shape {
    /// The number at the place that 32 bits have for it, or 64 bits.
    fn pick(self, data: &[u8], narrow: usize, wide: usize) -> Option<u64> {
        if self.wide {
            self.order.number(data, wide, 8)
        } else {
            self.order.number(data, narrow, 4)
        }
    }

    fn small(self, data: &[u8], narrow: usize, wide: usize) -> Option<u16> {
        self.order.u16(data, if self.wide { wide } else { narrow })
    }

    fn header(self) -> u64 {
        if self.wide {
            64
        } else {
            52
        }
    }

    fn section(self) -> u64 {
        if self.wide {
            64
        } else {
            40
        }
    }

    fn segment(self) -> u64 {
        if self.wide {
            56
        } else {
            32
        }
    }

    fn symbol(self) -> u64 {
        if self.wide {
            24
        } else {
            16
        }
    }

    fn dynamic(self) -> u64 {
        if self.wide {
            16
        } else {
            8
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Section {
    name: u32,
    kind: u32,
    flags: u64,
    offset: u64,
    size: u64,
    link: u32,
}

#[derive(Debug, Clone, Copy)]
struct Segment {
    kind: u32,
    offset: u64,
    address: u64,
    size: u64,
}

/// What the dynamic section says.
#[derive(Debug, Default)]
struct Dynamic {
    needed: Vec<u64>,
    own_name: Option<u64>,
    strings: Option<u64>,
    strings_size: Option<u64>,
    symbols: Option<u64>,
    hash: Option<u64>,
    gnu_hash: Option<u64>,
}

/// Read one program or library.
pub(super) fn read(part: &mut Part<'_>, out: &mut Tables) -> Result<()> {
    let head = part.up_to(0, 64)?;
    let shape = match (head.get(4), head.get(5)) {
        (Some(class @ (1 | 2)), Some(order @ (1 | 2))) => Shape {
            wide: *class == 2,
            order: if *order == 2 {
                Order::Big
            } else {
                Order::Little
            },
        },
        _ => {
            out.damaged("its header names no kind of ELF");
            return Ok(());
        }
    };
    let (Some(kind), Some(machine)) = (shape.order.u16(&head, 16), shape.order.u16(&head, 18))
    else {
        out.damaged("its header is cut off");
        return Ok(());
    };
    let processor = MACHINES
        .iter()
        .find(|(number, _)| *number == machine)
        .map_or_else(
            || format!("processor number {machine}"),
            |(_, name)| (*name).to_string(),
        );
    out.kind = format!(
        "ELF, {processor}, {} bits",
        if shape.wide { 64 } else { 32 }
    );
    if (head.len() as u64) < shape.header() {
        out.damaged("its header is cut off");
        return Ok(());
    }
    if kind == TYPE_MEMORY {
        // What was in memory may be secret, and is no program.
        out.taken_apart = false;
        return Ok(());
    }

    let sections = sections(part, shape, &head, out)?;
    let mut code = sections
        .iter()
        .filter(|section| section.flags & FLAG_CODE != 0 && section.size > 0)
        .peekable();
    if code.peek().is_some() && code.all(|section| section.kind == SECTION_EMPTY) {
        // Data for a debugger: the program itself is another file.
        out.taken_apart = false;
        return Ok(());
    }
    let segments = segments(part, shape, &head, out)?;
    let object = kind == TYPE_OBJECT;

    // Where texts may stand: what is in memory and holds no instructions.
    // Without a table of sections, everything that is loaded.
    let names = section_names(part, shape, &head, &sections)?;
    let mut statements = 0;
    for section in &sections {
        let name = usize::try_from(section.name)
            .ok()
            .and_then(|at| name_in(&names, at, 64))
            .unwrap_or("");
        let texts = section.kind == SECTION_PROGRAM
            && section.flags & FLAG_LOADED != 0
            && section.flags & FLAG_CODE == 0
            && ![
                ".eh_frame",
                ".gcc_except_table",
                ".data.rel.ro",
                ".got",
                ".gopclntab",
            ]
            .iter()
            .any(|start| name.starts_with(start));
        if name == module::SECTION && section.kind == SECTION_PROGRAM {
            statements += 1;
            if statements > 1 {
                // `elf_validity_cache_index_info` in `kernel/module/main.c`:
                // "Only one .modinfo section must exist."
                out.damaged("it says twice what it is");
            } else if section.flags & FLAG_PACKED != 0 {
                out.damaged("what it says about itself is packed");
            } else if section.size > out.most_bytes {
                out.too_long();
            } else {
                let held = part.up_to(section.offset, section.size)?;
                if (held.len() as u64) < section.size {
                    out.damaged("what it says about itself is not all in the file");
                }
                module::read(&held, out);
            }
        }
        if texts {
            out.data.push((section.offset, section.size));
        } else if name.ends_with(".gopclntab") {
            out.named.push((section.offset, section.size));
        }
    }
    if sections.is_empty() {
        out.data.extend(
            segments
                .iter()
                .filter(|segment| segment.kind == SEGMENT_LOAD)
                .map(|segment| (segment.offset, segment.size)),
        );
    }

    // The tables of symbols: the one for the loader, and the full one, of
    // which a program that is ready to run needs only what it holds itself.
    let mut symbols_at = None;
    for (wanted, imports) in [(SECTION_DYNAMIC_SYMBOLS, true), (SECTION_SYMBOLS, object)] {
        let Some(table) = sections.iter().find(|section| section.kind == wanted) else {
            continue;
        };
        let strings = usize::try_from(table.link)
            .ok()
            .and_then(|link| sections.get(link));
        let Some(strings) = strings else {
            out.damaged("its table of names has no texts");
            continue;
        };
        if wanted == SECTION_DYNAMIC_SYMBOLS {
            symbols_at = Some(table.offset);
        }
        let count = table.size / shape.symbol();
        symbols(
            part,
            shape,
            (table.offset, count),
            (strings.offset, strings.size),
            imports,
            out,
        )?;
    }

    // The libraries, by what the loader reads: the segment, or the section
    // where there is no table of segments.
    let place = segments
        .iter()
        .find(|segment| segment.kind == SEGMENT_DYNAMIC)
        .map(|segment| (segment.offset, segment.size))
        .or_else(|| {
            sections
                .iter()
                .find(|section| section.kind == SECTION_DYNAMIC)
                .map(|section| (section.offset, section.size))
        });
    let Some((offset, size)) = place else {
        return Ok(());
    };
    let dynamic = dynamic(part, shape, offset, size, out)?;
    let mapped = |address: u64| {
        segments
            .iter()
            .filter(|segment| segment.kind == SEGMENT_LOAD)
            .find_map(|segment| {
                let inside = address.checked_sub(segment.address)?;
                (inside < segment.size).then(|| segment.offset.saturating_add(inside))
            })
    };
    let strings = dynamic.strings.and_then(mapped);
    let Some(strings) = strings else {
        if !dynamic.needed.is_empty() {
            out.damaged("the texts of its table of libraries are not in the file");
        }
        return Ok(());
    };
    if dynamic.needed.len() > MOST_LIBRARIES {
        out.too_long();
    }
    for at in dynamic.needed.iter().take(MOST_LIBRARIES) {
        match part.name(strings.saturating_add(*at), MOST_NAME)? {
            Some(name) => out.library(&name),
            None => out.damaged("a name in its table of libraries is not in the file"),
        }
    }
    if let Some(at) = dynamic.own_name {
        // Without it the name of the file has to do.
        if let Some(name) = part.name(strings.saturating_add(at), MOST_NAME)? {
            out.own_name(&name);
        }
    }
    // The table that the loader uses, where the sections do not show it.
    let Some(symbols_offset) = dynamic.symbols.and_then(mapped) else {
        return Ok(());
    };
    if symbols_at == Some(symbols_offset) {
        return Ok(());
    }
    let count = match (
        dynamic.hash.and_then(mapped),
        dynamic.gnu_hash.and_then(mapped),
    ) {
        (Some(hash), _) => part
            .entry(hash.saturating_add(4), 4)?
            .and_then(|entry| shape.order.place(&entry, 0)),
        (None, Some(hash)) => count_by_gnu_hash(part, shape, hash)?,
        (None, None) => None,
    };
    // The texts mostly follow the symbols: a bound where no table says how
    // many there are.
    let up_to_strings = strings
        .checked_sub(symbols_offset)
        .filter(|distance| *distance > 0)
        .map(|distance| distance / shape.symbol());
    let Some(count) = count.or(up_to_strings) else {
        out.damaged("its table of names does not say how long it is");
        return Ok(());
    };
    let strings_size = dynamic
        .strings_size
        .unwrap_or_else(|| part.size().saturating_sub(strings));
    symbols(
        part,
        shape,
        (symbols_offset, count),
        (strings, strings_size),
        true,
        out,
    )
}

fn sections(
    part: &mut Part<'_>,
    shape: Shape,
    head: &[u8],
    out: &mut Tables,
) -> Result<Vec<Section>> {
    let offset = shape.pick(head, 32, 40).unwrap_or(0);
    let entry = shape.small(head, 46, 58).unwrap_or(0);
    let mut count = u64::from(shape.small(head, 48, 60).unwrap_or(0));
    if offset == 0 {
        return Ok(Vec::new());
    }
    if u64::from(entry) != shape.section() {
        if count > 0 {
            out.damaged("its table of sections is not as the format has it");
        }
        return Ok(Vec::new());
    }
    let parse = |data: &[u8]| -> Option<Section> {
        Some(Section {
            name: shape.order.u32(data, 0)?,
            kind: shape.order.u32(data, 4)?,
            flags: shape.pick(data, 8, 8)?,
            offset: shape.pick(data, 16, 24)?,
            size: shape.pick(data, 20, 32)?,
            link: shape.order.u32(data, if shape.wide { 40 } else { 24 })?,
        })
    };
    if count == 0 {
        // More sections than the header has room for: the first one says how
        // many.
        count = part
            .entry(offset, usize::from(entry))?
            .and_then(|data| parse(&data))
            .map_or(0, |first| first.size);
    }
    let bytes = count.saturating_mul(shape.section());
    if bytes > out.most_bytes {
        out.too_long();
        return Ok(Vec::new());
    }
    let Some(table) = part.bytes(offset, bytes)? else {
        out.damaged("its table of sections is not in the file");
        return Ok(Vec::new());
    };
    Ok(table
        .chunks_exact(usize::from(entry))
        .filter_map(parse)
        .collect())
}

fn section_names(
    part: &mut Part<'_>,
    shape: Shape,
    head: &[u8],
    sections: &[Section],
) -> Result<Vec<u8>> {
    let mut index = u32::from(shape.small(head, 50, 62).unwrap_or(0));
    if index == 0xFFFF {
        index = sections.first().map_or(0, |first| first.link);
    }
    let held = usize::try_from(index)
        .ok()
        .and_then(|index| sections.get(index));
    match held {
        Some(section) => part.up_to(section.offset, section.size.min(1024 * 1024)),
        None => Ok(Vec::new()),
    }
}

fn segments(
    part: &mut Part<'_>,
    shape: Shape,
    head: &[u8],
    out: &mut Tables,
) -> Result<Vec<Segment>> {
    let offset = shape.pick(head, 28, 32).unwrap_or(0);
    let entry = shape.small(head, 42, 54).unwrap_or(0);
    let count = u64::from(shape.small(head, 44, 56).unwrap_or(0));
    if offset == 0 || count == 0 {
        return Ok(Vec::new());
    }
    if u64::from(entry) != shape.segment() {
        out.damaged("its table of segments is not as the format has it");
        return Ok(Vec::new());
    }
    if count > MOST_ENTRIES {
        out.too_long();
    }
    let count = count.min(MOST_ENTRIES);
    let Some(table) = part.bytes(offset, count * shape.segment())? else {
        out.damaged("its table of segments is not in the file");
        return Ok(Vec::new());
    };
    Ok(table
        .chunks_exact(usize::from(entry))
        .filter_map(|data| {
            Some(Segment {
                kind: shape.order.u32(data, 0)?,
                offset: shape.pick(data, 4, 8)?,
                address: shape.pick(data, 8, 16)?,
                size: shape.pick(data, 16, 32)?,
            })
        })
        .collect())
}

fn dynamic(
    part: &mut Part<'_>,
    shape: Shape,
    offset: u64,
    size: u64,
    out: &mut Tables,
) -> Result<Dynamic> {
    let mut found = Dynamic::default();
    let entry = shape.dynamic();
    let count = (size / entry).min(MOST_ENTRIES);
    let Some(table) = part.bytes(offset, count * entry)? else {
        out.damaged("its table of libraries is not in the file");
        return Ok(found);
    };
    let mut ended = size / entry <= MOST_ENTRIES;
    for data in table.chunks_exact(usize::try_from(entry).unwrap_or(16)) {
        let (Some(tag), Some(value)) = (shape.pick(data, 0, 0), shape.pick(data, 4, 8)) else {
            continue;
        };
        match tag {
            0 => {
                ended = true;
                break;
            }
            NEEDED => found.needed.push(value),
            OWN_NAME => found.own_name = Some(value),
            STRINGS => found.strings = Some(value),
            STRINGS_SIZE => found.strings_size = Some(value),
            SYMBOLS => found.symbols = Some(value),
            HASH => found.hash = Some(value),
            GNU_HASH => found.gnu_hash = Some(value),
            _ => {}
        }
    }
    if !ended {
        out.too_long();
    }
    Ok(found)
}

/// How many symbols there are, by the table of hashes that GNU programs use:
/// the last chain ends at the last symbol.
fn count_by_gnu_hash(part: &mut Part<'_>, shape: Shape, at: u64) -> Result<Option<u64>> {
    let Some(head) = part.entry(at, 16)? else {
        return Ok(None);
    };
    let field = |index: usize| shape.order.place(&head, index * 4).unwrap_or(0);
    let (buckets, first, words) = (field(0), field(1), field(2));
    let word = if shape.wide { 8 } else { 4 };
    let buckets_at = at
        .saturating_add(16)
        .saturating_add(words.saturating_mul(word));
    if buckets.saturating_mul(4) > part.size() {
        return Ok(None);
    }
    let Some(table) = part.bytes(buckets_at, buckets * 4)? else {
        return Ok(None);
    };
    let last = table
        .as_chunks::<4>()
        .0
        .iter()
        .filter_map(|data| shape.order.place(data, 0))
        .max()
        .unwrap_or(0);
    // Without a symbol that others may use, all symbols are imports, and the
    // table starts behind them.
    if last < first {
        return Ok(Some(first));
    }
    let chains = buckets_at.saturating_add(buckets * 4);
    let mut index = last;
    loop {
        let at = chains.saturating_add((index - first).saturating_mul(4));
        let Some(entry) = part.entry(at, 4)? else {
            return Ok(None);
        };
        index = index.saturating_add(1);
        if shape.order.place(&entry, 0).unwrap_or(1) & 1 == 1 {
            return Ok(Some(index));
        }
    }
}

/// Go through a table of symbols.
fn symbols(
    part: &mut Part<'_>,
    shape: Shape,
    (offset, count): (u64, u64),
    (strings, strings_size): (u64, u64),
    imports: bool,
    out: &mut Tables,
) -> Result<()> {
    let bytes = count.saturating_mul(shape.symbol());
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
    let (info_at, section_at) = if shape.wide { (4, 6) } else { (12, 14) };
    for data in table.chunks_exact(usize::try_from(shape.symbol()).unwrap_or(24)) {
        let (Some(name), Some(info), Some(section)) = (
            shape.order.u32(data, 0),
            data.get(info_at),
            shape.order.u16(data, section_at),
        ) else {
            continue;
        };
        let name = usize::try_from(name)
            .ok()
            .filter(|at| *at != 0)
            .and_then(|at| name_in(&texts, at, MOST_NAME));
        let Some(name) = name else { continue };
        // Behind the @ stands the version that is wanted of a symbol.
        let name = name.split('@').next().unwrap_or(name);
        if section == 0 {
            if imports {
                out.import(name);
            }
        } else if matches!(info & 0x0F, 2 | 10) {
            out.own(name);
        } else if imports && info & 0x0F == 1 {
            out.copied(name);
        }
    }
    Ok(())
}
