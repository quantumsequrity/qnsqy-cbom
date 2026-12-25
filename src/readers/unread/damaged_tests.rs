//! Damaged files of the kinds that this reader only names as not read. The
//! tests with damaged files in `robustness` want something to be found in each
//! example, which is not the case here.

use super::{foreign, keys, Look};

const FILES: [(&str, &str); 6] = [
    (
        foreign::NOTEBOOK,
        "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"x = '''\\n\",\"é '''\\n\",\
         \"h = hashlib.md5(b'x')\\n\"]}],\"nbformat\":4}",
    ),
    (
        "Nim",
        "import std/strutils\nlet a = \"\"\"\né\n\"\"\"\necho getMD5(\"x\")\n",
    ),
    (
        "lua",
        "d = [[\nhttps://a.example/md5.html\n]]\nlocal h = md5.sumhexa(x)\n",
    ),
    ("Racket", "(require file/md5)\n(md5 #\"é\")\n"),
    (
        "",
        "frontend a\n bind *:443 ssl crt /etc/é/a.pem\ntls:\n  - secretName: a\n",
    ),
    (
        "",
        "KEYMETADATA\t1\tarn:aws:kms:us-east-1:1:key/é\tECC_NIST_P256\tSIGN_VERIFY\n",
    ),
];

#[test]
fn a_damaged_file_does_not_make_this_reader_fail() {
    for (language, text) in FILES {
        let names = |text: &str| {
            let mut look = Look::default();
            match language {
                foreign::NOTEBOOK => look.notebook(text),
                "" => look.lines(text),
                _ => look.code(text, language),
            }
            look.result().is_some() || keys::line_of(text).is_some()
        };
        assert!(names(text), "{text}");
        let mut still = 0;
        for (at, sign) in text.char_indices() {
            // Cut there, and with something else in the place of one sign.
            let (before, after) = (&text[..at], &text[at + sign.len_utf8()..]);
            still += usize::from(names(before));
            for other in [
                "", "\"", "'", "\\", "(", "[[", "]", "}", ".", "\n", "é", "\0",
            ] {
                still += usize::from(names(&format!("{before}{other}{after}")));
            }
        }
        assert!(still > 0, "{text}");
    }
}
