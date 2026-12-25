//! Program code in languages that this tool does not read.
//!
//! Such a file is counted by the name of its language, and every report says
//! so: what is in it was not examined. A file is taken for one by the ending
//! of its name or by its first line (`#!/usr/bin/guile`). An ending that other
//! files have too counts only with a sign of the language in the text.

use std::sync::LazyLock;

use regex::bytes::Regex;

use crate::fsio::FileView;

/// The endings of names, and the language of such a file.
const BY_ENDING: &[(&str, &str)] = &[
    ("4gl", "Informix 4GL"),
    ("ahk", "AutoHotkey"),
    ("applescript", "AppleScript"),
    ("au3", "AutoIt"),
    ("awk", "awk"),
    ("bat", "Windows batch"),
    ("cfc", "ColdFusion"),
    ("cfm", "ColdFusion"),
    ("cl", "OpenCL"),
    ("cl", "Lisp"),
    ("cl", "CL of IBM i"),
    ("clj", "Clojure"),
    ("cljc", "Clojure"),
    ("cljs", "Clojure"),
    ("clle", "CL of IBM i"),
    ("clp", "CL of IBM i"),
    ("cmd", "Windows batch"),
    ("coffee", "CoffeeScript"),
    ("cr", "Crystal"),
    ("csh", "C shell"),
    ("cu", "CUDA"),
    ("d", "D"),
    ("el", "Lisp"),
    ("elm", "Elm"),
    ("ezt", "Easytrieve"),
    ("f", "Fortran"),
    ("f03", "Fortran"),
    ("f08", "Fortran"),
    ("f77", "Fortran"),
    ("f90", "Fortran"),
    ("f95", "Fortran"),
    ("fish", "fish"),
    ("for", "Fortran"),
    ("fs", "F#"),
    ("fsx", "F#"),
    ("ftn", "Fortran"),
    ("gd", "GDScript"),
    ("hx", "Haxe"),
    ("ipynb", "Jupyter notebook"),
    ("jcl", "JCL"),
    ("lhs", "literate Haskell"),
    ("lisp", "Lisp"),
    ("lsp", "Lisp"),
    ("ml", "OCaml"),
    ("nasm", "assembler"),
    ("nim", "Nim"),
    ("nrx", "NetRexx"),
    ("prg", "xBase"),
    ("purs", "PureScript"),
    ("raku", "Raku"),
    ("rakumod", "Raku"),
    ("rkt", "Racket"),
    ("s", "assembler"),
    ("asm", "assembler"),
    ("sas", "SAS"),
    ("scm", "Scheme"),
    ("sol", "Solidity"),
    ("sru", "PowerBuilder"),
    ("srw", "PowerBuilder"),
    ("sv", "Verilog"),
    ("tcsh", "C shell"),
    ("v", "Verilog"),
    ("vala", "Vala"),
    ("vhd", "VHDL"),
    ("vhdl", "VHDL"),
    ("zig", "Zig"),
];

/// Programs that a first line names, and the language of such a file.
const BY_PROGRAM: &[(&str, &str)] = &[
    ("awk", "awk"),
    ("csh", "C shell"),
    ("fish", "fish"),
    ("gawk", "awk"),
    ("guile", "Scheme"),
    ("mawk", "awk"),
    ("nawk", "awk"),
    ("ocaml", "OCaml"),
    ("octave", "Octave"),
    ("racket", "Racket"),
    ("raku", "Raku"),
    ("sbcl", "Lisp"),
    ("tcsh", "C shell"),
];

/// What the text has to say where other files have the same ending: patterns
/// of drawing programs, lists of what a file depends on, proofs.
static SIGNS: LazyLock<Vec<(&'static str, &'static str, Regex)>> = LazyLock::new(|| {
    [
        ("cl", "OpenCL", r"\b(?:__kernel|kernel\s+void|__global)\b"),
        (
            "cl",
            "Lisp",
            r"(?mi)^\s*\((?:defun|defpackage|in-package|def[a-z]+)\b",
        ),
        (
            "cl",
            "CL of IBM i",
            r"(?mi)^\s*(?:PGM|ENDPGM|DCL\s+VAR|DCL\s+&)",
        ),
        (
            "d",
            "D",
            r"(?m)^\s*(?:module|import)\s+[A-Za-z_][\w.]*\s*[;:,]",
        ),
        (
            "fs",
            "F#",
            r"(?m)^\s*(?:module|namespace|open)\s+[A-Z][\w.]*|^\s*let\s+\w",
        ),
        ("v", "Verilog", r"(?m)^\s*(?:module\s+\w|endmodule\b)"),
    ]
    .into_iter()
    .filter_map(|(ending, language, sign)| Some((ending, language, Regex::new(sign).ok()?)))
    .collect()
});

/// The name of the language of a file of program code that this tool does not
/// read.
pub(super) fn language_not_read(view: &FileView) -> Option<&'static str> {
    let head = view.head();
    if head.is_empty() || head.contains(&0) || !crate::parse::looks_like_text(head) {
        return None;
    }
    let ending = view.ext().to_ascii_lowercase();
    if SIGNS.iter().any(|(known, _, _)| *known == ending) {
        return SIGNS
            .iter()
            .find(|(known, _, sign)| *known == ending && sign.is_match(head))
            .map(|(_, language, _)| *language);
    }
    BY_ENDING
        .iter()
        .find(|(known, _)| *known == ending)
        .map(|(_, language)| *language)
        .or_else(|| by_first_line(head))
}

fn by_first_line(head: &[u8]) -> Option<&'static str> {
    let program = super::program_of_first_line(head)?;
    BY_PROGRAM
        .iter()
        .find(|(known, _)| *known == program)
        .map(|(_, language)| *language)
}

/// Whether the first part of a file is a text in EBCDIC, as a program from a
/// mainframe is that was copied byte by byte: almost only the letters,
/// digits, blanks and signs of that code, with many blanks.
pub(super) fn is_ebcdic(head: &[u8]) -> bool {
    let sample = head.get(..head.len().min(4096)).unwrap_or(head);
    if sample.len() < 40 {
        return false;
    }
    let blanks = sample.iter().filter(|c| **c == 0x40).count();
    let known = sample
        .iter()
        .filter(|c| {
            matches!(**c,
                0x05 | 0x0D | 0x15 | 0x25 | 0x40 | 0x4B..=0x50 | 0x5A..=0x61 | 0x6B..=0x6F
                | 0x7A..=0x7F | 0x81..=0x89 | 0x91..=0x99 | 0xA2..=0xA9 | 0xC0..=0xC9
                | 0xD0..=0xD9 | 0xE2..=0xE9 | 0xF0..=0xF9)
        })
        .count();
    let letters = sample.iter().filter(|c| **c >= 0x81).count();
    blanks * 20 >= sample.len() && known * 100 >= sample.len() * 97 && letters * 4 >= sample.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn language(name: &str, text: &str) -> Option<&'static str> {
        let view = FileView::from_bytes(name, text.as_bytes().to_vec(), &Limits::default());
        language_not_read(&view)
    }

    #[test]
    fn a_language_is_named_by_ending_or_first_line() {
        assert_eq!(language("a.adb", "with Ada.Text_IO;\n"), None);
        assert_eq!(language("A.F90", "program a\nend\n"), Some("Fortran"));
        assert_eq!(language("run", "#!/usr/bin/env guile3.0\n"), Some("Scheme"));
        assert_eq!(language("run", "#!/usr/bin/gawk -f\n"), Some("awk"));
        assert_eq!(language("a.txt", "with Ada.Text_IO;\n"), None);
        assert_eq!(language("run", "#!/bin/false\n"), None);
        assert_eq!(language("a.nim", ""), None);
    }

    #[test]
    fn an_ending_of_several_kinds_of_files_needs_a_sign() {
        assert_eq!(
            language("a.d", "module a.b;\nimport std.stdio;\n"),
            Some("D")
        );
        assert_eq!(language("a.d", "a.o: a.c a.h\n"), None);
        assert_eq!(language("a.fs", "module A\nlet x = 1\n"), Some("F#"));
        assert_eq!(
            language("a.fs", "void main() { gl_FragColor = x; }\n"),
            None
        );
        assert_eq!(
            language("a.cl", "PGM\nDCL VAR(&A) TYPE(*CHAR)\nENDPGM\n"),
            Some("CL of IBM i")
        );
        assert_eq!(language("a.cl", "(defun f () 1)\n"), Some("Lisp"));
        assert_eq!(language("a.v", "Theorem x : True.\n"), None);
    }

    #[test]
    fn text_in_ebcdic_is_known_and_text_in_ascii_is_not() {
        let ebcdic = |text: &str| -> Vec<u8> {
            text.bytes()
                .map(|c| match c {
                    b'A'..=b'I' => 0xC1 + (c - b'A'),
                    b'J'..=b'R' => 0xD1 + (c - b'J'),
                    b'S'..=b'Z' => 0xE2 + (c - b'S'),
                    b'0'..=b'9' => 0xF0 + (c - b'0'),
                    b'.' => 0x4B,
                    b'\'' => 0x7D,
                    b'-' => 0x60,
                    _ => 0x40,
                })
                .collect()
        };
        let text =
            "       IDENTIFICATION DIVISION.       PROGRAM-ID. CARD.           CALL 'CSNBENC'";
        assert!(is_ebcdic(&ebcdic(text)));
        assert!(!is_ebcdic(text.as_bytes()));
        assert!(!is_ebcdic(&[0x40; 20]));
        assert!(!is_ebcdic(
            "größer als übrige Wörter, für die Prüfung der Länge".as_bytes()
        ));
    }
}
