//! Programs of older systems and other kinds, bytecode too: which kind a file is, by its
//! first bytes.
//! They are not taken apart, and that is said with their kind.
//!
//! Most of these formats start with two bytes only. A file counts as one of
//! them when the rest of its header fits as well: the number of sections,
//! the name of the first one, the sizes.

use super::part::Order;

/// How the code starts that LLVM turns into a program later.
const BITCODE: [&[u8]; 2] = [b"BC\xC0\xDE", b"\xDE\xC0\x17\x0B"];
/// The words for it.
pub(super) const LLVM: &str = "LLVM bitcode";
/// The words for a module or an object file of WebAssembly.
pub(super) const WASM: &str = "WebAssembly module";

/// The words for a file of compiled Python.
pub(super) const PYTHON: &str = "compiled Python";

/// Compiled Python that runs without its source. It begins with two bytes for
/// the version and a line end (`importlib.util.MAGIC_NUMBER`). In a folder
/// whose name is `__pycache__` it belongs to a source that lies beside the
/// folder and is read; without that source Python does not use it (PEP 3147,
/// "Case 3"). In any other folder it runs alone ("Case 4"). Up to Python 3.4
/// the optimised form had the ending `pyo` (PEP 488).
pub(super) fn python(rel: &str, head: &[u8]) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    let ending = name.rsplit_once('.').map_or("", |(_, ending)| ending);
    ["pyc", "pyo"]
        .iter()
        .any(|known| ending.eq_ignore_ascii_case(known))
        && head.get(2..4) == Some(b"\r\n")
        && !rel.split('/').any(|part| part == "__pycache__")
}

/// The kind of an older program; `None` for any other file.
pub(super) fn kind(head: &[u8], size: u64) -> Option<&'static str> {
    if head.starts_with(b"NetWare Loadable Module\x1A") {
        return Some("NetWare module (NLM)");
    }
    if BITCODE.iter().any(|start| head.starts_with(start)) {
        return Some(LLVM);
    }
    if web_assembly(head) {
        return Some(WASM);
    }
    if head.starts_with(b"Joy!peff") {
        return Some("classic Mac OS program (PEF)");
    }
    if head.starts_with(b"<bigaf>\n") || head.starts_with(b"<aiaff>\n") {
        return Some("AIX static or shared library (archive)");
    }
    hp_ux(head)
        .or_else(|| coff(head, size))
        .or_else(|| a_out(head, size))
}

/// A module or a component of WebAssembly: a mark of four bytes, a version and
/// a layer, each of two bytes with the low one first. The versions so far are
/// small numbers, and the layer is 0 (module) or 1 (component). A file with
/// other numbers there, or one that is cut off in them, counts too: it is not
/// read either. Only where they are letters is it a text.
fn web_assembly(head: &[u8]) -> bool {
    head.strip_prefix(b"\0asm").is_some_and(|rest| {
        rest.get(..4)
            .is_none_or(|numbers| !numbers.iter().all(|b| (0x20..0x7F).contains(b)))
    })
}

/// The kind of a file in the bytecode of a language, which a program of its
/// own runs; `None` for any other file. All of them start with a mark that no
/// text has.
pub(super) fn bytecode(head: &[u8]) -> Option<&'static str> {
    // `FOR1` alone is any file of the form IFF; the kind stands behind the
    // size.
    if head.starts_with(b"FOR1") && head.get(8..12) == Some(b"BEAM") {
        return Some("Erlang module (BEAM)");
    }
    // The version as two digits, then a number: the format or, in the older
    // versions, the order of the bytes.
    if let Some([version, next, ..]) = head.strip_prefix(b"\x1BLua") {
        return (matches!(version, 0x40..=0x5F) && *next < 0x20).then_some("Lua bytecode");
    }
    // The version, which a changed LuaJIT has from 0x80 on, then switches.
    if let Some([version, switches, ..]) = head.strip_prefix(b"\x1BLJ") {
        let known = matches!(version, 1..=0x1F | 0x80..);
        return (known && !matches!(switches, 0x20..=0x7E)).then_some("LuaJIT bytecode");
    }
    // A number of eight bytes with the low one first, or all its bits turned
    // round in the form that is made for comparing two versions.
    let mark = Order::Little.number(head, 0, 8)?;
    (mark == HERMES || mark == !HERMES).then_some("Hermes bytecode")
}

/// The number with which bytecode of Hermes starts, the engine for JavaScript
/// of React Native.
const HERMES: u64 = 0x1F19_03C1_03BC_1FC6;

/// The programs of HP-UX for PA-RISC in 32 bits.
fn hp_ux(head: &[u8]) -> Option<&'static str> {
    let order = Order::Big;
    let processor = matches!(order.u16(head, 0)?, 0x020B | 0x0210 | 0x0214);
    let kind = matches!(
        order.u16(head, 2)?,
        0x0104 | 0x0106 | 0x0107 | 0x0108 | 0x010B | 0x010D | 0x010E
    );
    // The format has two versions, written as dates.
    let version = matches!(order.u32(head, 4)?, 85_082_112 | 87_102_412);
    (processor && kind && version).then_some("HP-UX program (SOM)")
}

/// The family of COFF: a header of 20 bytes (24 in the 64-bit form of AIX),
/// one more header in a program, then the sections with their names.
fn coff(head: &[u8], size: u64) -> Option<&'static str> {
    let big = Order::Big.u16(head, 0)?;
    let little = Order::Little.u16(head, 0)?;
    let (order, wide, label) = match (big, little) {
        (0x01DF, _) => (Order::Big, false, "AIX program (XCOFF)"),
        (0x01EF | 0x01F7, _) => (Order::Big, true, "AIX program (XCOFF)"),
        (0x0160 | 0x0163 | 0x0140, _) => (Order::Big, false, "MIPS program (ECOFF)"),
        (0x0150 | 0x0208 | 0x020C, _) => (Order::Big, false, "Motorola 68000 program (COFF)"),
        (_, 0x0183 | 0x0188) => (Order::Little, false, "Alpha program (ECOFF)"),
        (_, 0x0162 | 0x0166) => (Order::Little, false, "MIPS program (ECOFF)"),
        (
            _,
            0x014C | 0x8664 | 0x01C0 | 0x01C2 | 0x01C4 | 0xAA64 | 0x0200 | 0x0184 | 0x01A2 | 0x01F0,
        ) => (Order::Little, false, "COFF object or program"),
        _ => return None,
    };
    let sections = order.u16(head, 2)?;
    let optional = usize::from(order.u16(head, 16)?);
    // Where the table of symbols is, and how many there are.
    let (symbols, count) = if wide {
        (order.number(head, 8, 8)?, order.place(head, 20)?)
    } else {
        (order.place(head, 8)?, order.place(head, 12)?)
    };
    let first = if wide { 24 } else { 20 } + optional;
    let name = head.get(first..first + 8)?;
    let end = name.iter().position(|byte| *byte == 0).unwrap_or(8);
    let (text, rest) = name.split_at_checked(end)?;
    let named = matches!(text.first(), Some(b'.' | b'/' | b'_'))
        && text.len() >= 2
        && text.iter().all(u8::is_ascii_graphic)
        && rest.iter().all(|byte| *byte == 0);
    let fits = (1..=4096).contains(&sections)
        && matches!(optional, 0 | 28 | 56 | 72 | 80 | 110 | 120)
        && symbols <= size
        && count <= size;
    (named && fits).then_some(label)
}

/// The first format of UNIX programs: a header of eight numbers, of which
/// the first names the kind and the next give the sizes of the parts.
fn a_out(head: &[u8], size: u64) -> Option<&'static str> {
    let kind = |value: u16| matches!(value, 0x0107 | 0x0108 | 0x010B | 0x00CC);
    // The kind stands in the low half of the first number; the high half
    // names the processor, of which there are few.
    let little = kind(Order::Little.u16(head, 0)?) && *head.get(2)? < 0x90;
    let big = kind(Order::Big.u16(head, 2)?) && *head.get(1)? < 0x90 && head.first()? & 0x3C == 0;
    if !little && !big {
        return None;
    }
    let fits = |order: Order| {
        let sizes: Option<Vec<u64>> = (1..8).map(|at| order.place(head, at * 4)).collect();
        let Some([text, data, _, symbols, start, text_moves, data_moves]) = sizes.as_deref() else {
            return false;
        };
        let parts = text + data + symbols + text_moves + data_moves;
        // The parts fill the file, but for the header and the names.
        *text > 0
            && parts <= size
            && parts.saturating_mul(4) >= size
            && *start < 0xF000_0000
            && text & 3 == 0
    };
    (fits(Order::Little) || fits(Order::Big)).then_some("UNIX program (a.out)")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn numbers(order: Order, values: &[u32]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| match order {
                Order::Big => value.to_be_bytes(),
                Order::Little => value.to_le_bytes(),
            })
            .collect()
    }

    /// A COFF header with one section.
    fn header(order: Order, magic: u16, optional: u16, section: &[u8; 8]) -> Vec<u8> {
        let two = |value: u16| match order {
            Order::Big => value.to_be_bytes(),
            Order::Little => value.to_le_bytes(),
        };
        let mut head = two(magic).to_vec();
        head.extend(two(1));
        head.extend(numbers(order, &[0, 60, 1]));
        head.extend(two(optional));
        head.extend(two(0));
        head.extend(vec![1; usize::from(optional)]);
        head.extend(section);
        head.extend([0; 64]);
        head
    }

    #[test]
    fn the_older_kinds_are_told_apart() {
        for (order, magic, optional, label) in [
            (Order::Big, 0x01DF, 72, "AIX program (XCOFF)"),
            (Order::Big, 0x0160, 56, "MIPS program (ECOFF)"),
            (Order::Little, 0x0183, 80, "Alpha program (ECOFF)"),
            (Order::Little, 0x014C, 0, "COFF object or program"),
            (Order::Little, 0x8664, 0, "COFF object or program"),
            (Order::Little, 0x014C, 28, "COFF object or program"),
        ] {
            let head = header(order, magic, optional, b".text\0\0\0");
            assert_eq!(kind(&head, 4096), Some(label));
            // A file with these two bytes and no section with a name.
            let other = header(order, magic, optional, &[0x9C, 3, 0, 1, 2, 3, 4, 5]);
            assert_eq!(kind(&other, 4096), None);
            assert_eq!(kind(&head[..head.len() - 80], 4096), None, "cut off");
        }
        let mut som = vec![0x02, 0x10, 0x01, 0x07];
        som.extend(numbers(Order::Big, &[87_102_412, 0, 0]));
        assert_eq!(kind(&som, 4096), Some("HP-UX program (SOM)"));
        som[4] = 0;
        assert_eq!(kind(&som, 4096), None);
        // Linux on Intel and SunOS on SPARC.
        let linux = numbers(
            Order::Little,
            &[0x0064_010B, 4096, 1024, 0, 0, 0x1020, 0, 0],
        );
        assert_eq!(kind(&linux, 6144), Some("UNIX program (a.out)"));
        let sun = numbers(Order::Big, &[0x8103_010B, 8192, 8192, 0, 0, 0x2020, 0, 0]);
        assert_eq!(kind(&sun, 16384), Some("UNIX program (a.out)"));
        assert_eq!(kind(&sun, 100), None, "the parts are larger than the file");
        assert_eq!(kind(&sun, 1_000_000), None, "the parts are a small bit");
        for head in [&b""[..], b"L", b"L\x01", b"text that starts like nothing"] {
            assert_eq!(kind(head, head.len() as u64), None);
        }
        assert_eq!(kind(b"BC\xC0\xDE\x35\x14\0\0", 4096), Some(LLVM));
        assert_eq!(
            kind(b"NetWare Loadable Module\x1A\x04\0\0\0", 4096),
            Some("NetWare module (NLM)")
        );
    }

    #[test]
    fn web_assembly_is_known_by_its_mark_and_version() {
        for head in [
            &b"\0asm\x01\0\0\0"[..],
            b"\0asm\x01\0\0\0\x01\x04\x01\x60\0\0",
            b"\0asm\x0D\0\x01\0\0\x20",
            // Cut off behind the mark and in the version.
            b"\0asm",
            b"\0asm\x01\0",
            b"\0asm\x01\0\0",
            // A version and a layer that no specification has.
            b"\0asm\x01\0\x02\0",
            b"\0asm\x01\0\0\x01",
            b"\0asm\x01\x02\x03\x04",
        ] {
            assert_eq!(kind(head, 4096), Some(WASM), "{head:?}");
            assert_eq!(bytecode(head), None);
        }
        for head in [
            &b"\0as"[..],
            b"asm\x01\0\0\0",
            b"\0ASM\x01\0\0\0",
            b"\0asmbler of a kind",
        ] {
            assert_eq!(kind(head, 4096), None, "{head:?}");
        }
    }

    #[test]
    fn bytecode_is_known_by_more_than_its_first_letters() {
        for (head, label) in [
            (&b"FOR1\0\0\x02\x10BEAMAtU8"[..], "Erlang module (BEAM)"),
            (b"FOR1\0\0\x02\x10BEAM", "Erlang module (BEAM)"),
            (b"\x1BLua\x54\0\x19\x93\r\n\x1A\n", "Lua bytecode"),
            (b"\x1BLua\x51\0\x01\x04", "Lua bytecode"),
            (b"\x1BLua\x50\x01", "Lua bytecode"),
            (b"\x1BLJ\x02\x02", "LuaJIT bytecode"),
            (b"\x1BLJ\x01\0\x08", "LuaJIT bytecode"),
            (
                b"\xC6\x1F\xBC\x03\xC1\x03\x19\x1F\x60\0\0\0",
                "Hermes bytecode",
            ),
            (b"\x39\xE0\x43\xFC\x3E\xFC\xE6\xE0", "Hermes bytecode"),
        ] {
            assert_eq!(bytecode(head), Some(label), "{head:?}");
            assert_eq!(kind(head, 4096), None, "{head:?}");
        }
        for head in [
            &b""[..],
            // Other files of the form IFF, and one cut off before its kind.
            b"FOR1\0\0\x02\x10AIFF",
            b"FORM\0\0\x02\x10BEAM",
            b"FOR1\0\0\x02\x10BEA",
            // Texts, and the bare mark.
            b"\x1BLua",
            b"\x1BLua 5.4 is a language",
            b"\x1BLuaTeX",
            b"Lua\x54\0",
            b"\x1BLJ",
            b"\x1BLJ is a text",
            b"\x1BLJ\x02 text",
            b"\xC6\x1F\xBC\x03\xC1\x03\x19",
            b"\x1F\x19\x03\xC1\x03\xBC\x1F\xC6",
        ] {
            assert_eq!(bytecode(head), None, "{head:?}");
        }
    }
}
