//! Programs for Android, made by code, and the archives that carry them.

use super::part::Order;
use super::tests::{limits, mac, read_as, said, Bytes};

/// The code of one function: its units, and the places that its exceptions
/// lead to.
type Code = (Vec<u16>, Vec<u8>);

/// A program for Android with the functions of some classes.
#[derive(Default)]
struct Android {
    strings: Vec<String>,
    types: Vec<u64>,
    methods: Vec<(u64, u64)>,
    classes: Vec<(u64, Vec<(u64, Code)>)>,
}

impl Android {
    fn string(&mut self, text: &str) -> u16 {
        let index = self.strings.iter().position(|known| known == text);
        index.unwrap_or_else(|| {
            self.strings.push(text.to_string());
            self.strings.len() - 1
        }) as u16
    }

    fn class(&mut self, name: &str) -> u64 {
        let name = u64::from(self.string(&format!("L{name};")));
        let index = self.types.iter().position(|known| *known == name);
        index.unwrap_or_else(|| {
            self.types.push(name);
            self.types.len() - 1
        }) as u64
    }

    fn method(&mut self, class: &str, name: &str) -> u16 {
        let method = (self.class(class), u64::from(self.string(name)));
        let index = self.methods.iter().position(|known| *known == method);
        index.unwrap_or_else(|| {
            self.methods.push(method);
            self.methods.len() - 1
        }) as u16
    }

    /// `const-string`
    fn text(&mut self, register: u16, text: &str) -> [u16; 2] {
        [0x1A | register << 8, self.string(text)]
    }

    /// A call of a kind (0x71: static, 0x70: direct, 0x6E: virtual).
    fn call(&mut self, kind: u16, class: &str, name: &str, registers: &[u16]) -> [u16; 3] {
        let packed = registers
            .iter()
            .rev()
            .fold(0, |all, register| all << 4 | register);
        let count = registers.len() as u16;
        [kind | count << 12, self.method(class, name), packed]
    }

    fn function(&mut self, own: &str, units: Vec<u16>) {
        self.function_that_fails(own, units, Vec::new());
    }

    /// A function with a list of places for its exceptions.
    fn function_that_fails(&mut self, own: &str, units: Vec<u16>, handlers: Vec<u8>) {
        let method = self.method(own, &format!("f{}", self.methods.len()));
        let class = self.class(own);
        let code = (u64::from(method), (units, handlers));
        match self.classes.iter_mut().find(|(known, _)| *known == class) {
            Some((_, functions)) => functions.push(code),
            None => self.classes.push((class, vec![code])),
        }
    }

    fn bytes(&self, order: Order) -> Vec<u8> {
        self.bytes_from(order, 0)
    }

    /// The file, whose first byte is the one at `start` of a larger one.
    fn bytes_from(&self, order: Order, start: usize) -> Vec<u8> {
        let uleb = |mut value: u64| {
            let mut bytes = Vec::new();
            while value > 0x7F {
                bytes.push((value & 0x7F) as u8 | 0x80);
                value >>= 7;
            }
            bytes.push(value as u8);
            bytes
        };
        let strings = 0x70;
        let types = strings + 4 * self.strings.len();
        let methods = types + 4 * self.types.len();
        let classes = methods + 8 * self.methods.len();
        let mut data = Bytes::new(order);
        data.at(classes + 32 * self.classes.len() - 0x70);
        let base = start + 0x70;
        // The texts, the code and the lists of functions.
        let mut texts = Vec::new();
        for text in &self.strings {
            texts.push((base + data.data.len()) as u64);
            data.raw(&uleb(text.chars().count() as u64));
            data.raw(text.as_bytes()).raw(&[0]);
        }
        let mut lists = Vec::new();
        for (_, functions) in &self.classes {
            let mut list = [uleb(0), uleb(0), uleb(functions.len() as u64), uleb(0)].concat();
            let mut last = 0;
            for (method, (units, handlers)) in functions {
                data.at(data.data.len().next_multiple_of(4));
                let place = (base + data.data.len()) as u64;
                let tries = u64::from(!handlers.is_empty());
                data.n2(16)
                    .n2(0)
                    .n2(0)
                    .n2(tries)
                    .n4(0)
                    .n4(units.len() as u64);
                for unit in units {
                    data.n2(u64::from(*unit));
                }
                if tries == 1 {
                    data.at(data.data.len().next_multiple_of(4));
                    data.n4(0).n2(1).n2(1).raw(handlers);
                }
                list.extend([uleb(method - last), uleb(1), uleb(place)].concat());
                last = *method;
            }
            lists.push(((base + data.data.len()) as u64, 0));
            data.raw(&list);
        }
        let size = 0x70 + data.data.len();
        let mut file = Bytes::new(order);
        file.raw(if start == 0 {
            b"dex\n035\0"
        } else {
            b"dex\n041\0"
        });
        file.at(32).n4(size as u64).n4(0x70).n4(0x1234_5678).at(56);
        let place = |at: usize| (start + at) as u64;
        file.n4(self.strings.len() as u64).n4(place(strings));
        file.n4(self.types.len() as u64).n4(place(types)).at(88);
        file.n4(self.methods.len() as u64).n4(place(methods));
        file.n4(self.classes.len() as u64)
            .n4(place(classes))
            .at(0x70);
        for text in texts {
            file.n4(text);
        }
        for name in &self.types {
            file.n4(*name);
        }
        for (class, name) in &self.methods {
            file.n2(*class).n2(0).n4(*name);
        }
        for ((class, _), (list, _)) in self.classes.iter().zip(lists) {
            file.n4(*class).n4(1).n4(0).n4(0).n4(0).n4(0).n4(list).n4(0);
        }
        file.raw(&data.data[classes + 32 * self.classes.len() - 0x70..]);
        file.data
    }
}

const RETURN: u16 = 0x0E;
const CIPHER: &str = "javax/crypto/Cipher";
const DIGEST: &str = "java/security/MessageDigest";
const GET: &str = "getInstance";

/// A program with one call of every kind that is told apart.
fn example() -> Android {
    let mut app = Android::default();
    let own = "com/example/Own";
    // Cipher.getInstance("DES/ECB/PKCS5Padding")
    let mut code = app.text(0, "DES/ECB/PKCS5Padding").to_vec();
    code.extend(app.call(0x71, CIPHER, GET, &[0]));
    // MessageDigest.getInstance(argument)
    code.extend(app.call(0x71, DIGEST, GET, &[5]));
    // Mac.getInstance("HmacSHA1", provider)
    code.extend(app.text(1, "HmacSHA1"));
    code.extend(app.text(2, "BC"));
    code.extend(app.call(0x71, "javax/crypto/Mac", GET, &[1, 2]));
    // new SecretKeySpec(bytes, "RC4")
    code.extend(app.text(3, "RC4"));
    code.extend(app.call(
        0x70,
        "javax/crypto/spec/SecretKeySpec",
        "<init>",
        &[0, 1, 3],
    ));
    // new SecretKeySpec(bytes, "something")
    code.extend(app.text(3, "something"));
    code.extend(app.call(
        0x70,
        "javax/crypto/spec/SecretKeySpec",
        "<init>",
        &[0, 1, 3],
    ));
    // The class of a library, and a text that no call is given.
    code.extend(app.call(
        0x70,
        "org/bouncycastle/crypto/engines/BlowfishEngine",
        "<init>",
        &[0],
    ));
    code.extend(app.text(4, "AES/CBC/PKCS5Padding"));
    code.push(RETURN);
    app.function(own, code);
    app
}

const SAID: [&str; 7] = [
    "crypto/program/aes-cbc: is only named: holds the text \"AES/CBC/PKCS5Padding\", and no call \
     was seen that is given it",
    "crypto/program/blowfish: can call it: names org.bouncycastle.crypto.engines.BlowfishEngine",
    "crypto/program/des-ecb: can call it: names Cipher.getInstance(\"DES/ECB/PKCS5Padding\")",
    "crypto/program/hmac-sha-1: can call it: names Mac.getInstance(\"HmacSHA1\")",
    "crypto/program/md5: is built in: holds org.spongycastle.crypto.digests.MD5Digest",
    "crypto/program/rc4: can call it: names new SecretKeySpec(\"RC4\")",
    "crypto/program/unknown-chosen-at-run-time: can call MessageDigest.getInstance; the algorithm \
     is given at run time",
];

/// Archives that carry a program: for Android, and for iOS.
pub(crate) fn in_archives() -> Vec<(&'static str, Vec<u8>)> {
    let zip = crate::archive::testing::zip_deflated;
    let android = example().bytes(Order::Little);
    let ios = mac(Order::Little, true, 0x0100_000C, &["CC_MD5"], b"");
    vec![
        ("app.apk", zip(&[("classes.dex", &android)])),
        ("app.aab", zip(&[("base/dex/classes2.dex", &android)])),
        ("App.ipa", zip(&[("Payload/App.app/App", &ios)])),
    ]
}

pub(super) fn sample() -> Vec<u8> {
    example().bytes(Order::Little)
}

#[test]
fn an_android_program_says_which_text_a_call_is_given() {
    let mut app = example();
    // A library between whose own classes a call says nothing.
    let own = app
        .call(
            0x70,
            "org/spongycastle/crypto/engines/DESEngine",
            "<init>",
            &[0],
        )
        .to_vec();
    app.function("org/spongycastle/crypto/digests/MD5Digest", own);
    for order in [Order::Little, Order::Big] {
        let data = app.bytes(order);
        let found = read_as("classes.dex", data.clone(), &limits(false));
        assert_eq!(said(&found), SAID);
        assert!(!found.partly_read);
        assert!(found.program_read);
        // Cut off anywhere, it is said and never a wrong find.
        for length in (8..data.len()).step_by(3) {
            let cut = read_as("classes.dex", data[..length].to_vec(), &limits(false));
            assert!(cut.partly_read, "{length}");
            for line in said(&cut) {
                assert!(SAID.contains(&line.as_str()), "{length}: {line}");
            }
        }
    }
}

/// What a function with these instructions is found to call.
fn calls(make: impl Fn(&mut Android) -> (Vec<u16>, Vec<u8>)) -> Vec<String> {
    let mut app = Android::default();
    let (units, handlers) = make(&mut app);
    app.function_that_fails("com/example/Own", units, handlers);
    let found = read_as("classes.dex", app.bytes(Order::Little), &limits(false));
    assert!(!found.partly_read);
    said(&found)
        .iter()
        .map(|line| {
            line.split(": ")
                .next()
                .unwrap()
                .replace("crypto/program/", "")
        })
        .collect()
}

const OPEN: &str = "unknown-chosen-at-run-time";

#[test]
fn a_text_is_followed_on_every_way_to_the_call() {
    // `flag ? "RC2" : "RC4"`: if-eqz +6, const-string, goto +3, const-string
    let either = calls(|app| {
        let mut code = vec![0x0538, 5];
        code.extend(app.text(0, "RC2"));
        code.push(0x0328);
        code.extend(app.text(0, "RC4"));
        code.extend(app.call(0x71, CIPHER, GET, &[0]));
        code.push(RETURN);
        (code, Vec::new())
    });
    assert_eq!(either, ["rc2", "rc4"]);
    // The text is there on one way only.
    let maybe = calls(|app| {
        let mut code = vec![0x0538, 4];
        code.extend(app.text(5, "RC2"));
        code.extend(app.call(0x71, CIPHER, GET, &[5]));
        code.push(RETURN);
        (code, Vec::new())
    });
    assert_eq!(maybe, ["rc2", OPEN]);
    // A loop that puts another text there before the next round.
    let around = calls(|app| {
        let mut code = app.text(0, "RC2").to_vec();
        code.extend(app.call(0x71, CIPHER, GET, &[0]));
        code.extend(app.text(0, "RC4"));
        // if-nez v5, back to the call
        code.extend([0x0539, 0xFFFB, RETURN]);
        (code, Vec::new())
    });
    assert_eq!(around, ["rc2", "rc4"]);
    // One of a table of ways, with a copy of the register.
    let table = calls(|app| {
        let mut code = app.text(1, "RC2").to_vec();
        // packed-switch v5, to the table 14 units on; without a match, go on
        code.extend([0x052B, 14, 0]);
        code.extend(app.text(1, "RC4"));
        // move-object v0, v1
        code.push(0x1007);
        code.extend(app.call(0x71, CIPHER, GET, &[0]));
        code.extend([RETURN, 0, 0, 0, 0]);
        // One entry: the way without the second text.
        code.extend([0x0100, 1, 0, 0, 5, 0]);
        (code, Vec::new())
    });
    assert_eq!(table, ["rc2", "rc4"]);
}

#[test]
fn what_is_no_text_of_the_file_is_not_known() {
    // The register is written again: by the result of a call, by a number,
    // and as the second half of a number of 64 bits. `DES` alone is a word
    // like any other, and is not listed as a name.
    for (between, register) in [(vec![0x000C], 0), (vec![0x0112], 1), (vec![0x0004], 1)] {
        let found = calls(|app| {
            let mut code = app.text(register, "DES").to_vec();
            code.extend(&between);
            code.extend(app.call(0x71, CIPHER, GET, &[register]));
            code.push(RETURN);
            (code, Vec::new())
        });
        assert_eq!(found, [OPEN], "{between:x?}");
    }
    // `const-wide/16 v2` leaves the registers beside it as they are.
    let found = calls(|app| {
        let mut code = app.text(1, "DES").to_vec();
        code.extend([0x0216, 1]);
        code.extend(app.call(0x71, CIPHER, GET, &[1]));
        code.push(RETURN);
        (code, Vec::new())
    });
    assert_eq!(found, ["des"]);
    // A name in the list of the texts, which this call may be given.
    let named = calls(|app| {
        let mut code = app.call(0x71, CIPHER, GET, &[5]).to_vec();
        for text in ["PBEWithMD5AndDES", "SHA1withRSA", "DES", "EC", "a/b/c"] {
            code.extend(app.text(0, text));
        }
        code.push(RETURN);
        (code, Vec::new())
    });
    assert_eq!(named.len(), 3, "{named:?}");
    assert!(named.contains(&OPEN.to_string()));
}

#[test]
fn behind_an_exception_only_what_is_set_there_is_known() {
    // try { getInstance("RC2") } catch { getInstance(v0), getInstance("RC4") }
    let found = calls(|app| {
        let mut code = app.text(0, "RC2").to_vec();
        code.extend(app.call(0x71, CIPHER, GET, &[0]));
        code.push(RETURN);
        let handler = code.len() as u8;
        code.extend(app.call(0x71, DIGEST, GET, &[0]));
        code.extend(app.text(0, "RC4"));
        code.extend(app.call(0x71, CIPHER, GET, &[0]));
        code.push(RETURN);
        // One list with one kind of exception; and one for all others (0x7F
        // is -1: one kind, and a place for the rest).
        (code, vec![1, 0x7F, 0, handler, handler])
    });
    assert_eq!(found, ["rc2", "rc4", OPEN]);
}

#[test]
fn the_key_store_of_android_names_the_hashes_of_a_key() {
    let builder = "android/security/keystore/KeyGenParameterSpec$Builder";
    // filled-new-array {v1, v2}, move-result-object v3
    let short = calls(|app| {
        let mut code = app.text(1, "SHA-256").to_vec();
        code.extend(app.text(2, "SHA-1"));
        code.extend([0x2024, 0, 0x0021, 0x030C]);
        code.extend(app.call(0x6E, builder, "setDigests", &[0, 3]));
        code.push(RETURN);
        (code, Vec::new())
    });
    assert_eq!(short, ["sha-1", "sha-256"]);
    // new-array v3, v4; aput-object v1, v3, v5; and nothing for "NONE".
    let long = calls(|app| {
        let mut code = vec![0x4323, 0];
        code.extend(app.text(1, "SHA-512"));
        code.extend([0x014D, 0x0503]);
        code.extend(app.text(1, "NONE"));
        code.extend([0x014D, 0x0603]);
        code.extend(app.call(0x6E, builder, "setDigests", &[0, 3]));
        code.push(RETURN);
        (code, Vec::new())
    });
    assert_eq!(long, ["sha-512"]);
}

#[test]
fn calls_with_many_registers_and_long_numbers_are_read() {
    let found = calls(|app| {
        let text = app.string("DESede/CBC/PKCS5Padding");
        let method = app.method(CIPHER, GET);
        // const-string/jumbo v20; invoke-static/range {v20 .. v21}
        let code = vec![0x141B, text, 0, 0x0277, method, 20, RETURN];
        (code, Vec::new())
    });
    assert_eq!(found, ["3des-cbc"]);
}

#[test]
fn the_programs_that_the_runtime_keeps_are_read() {
    let program = example().bytes(Order::Little);
    let alone = said(&read_as("classes.dex", program.clone(), &limits(false)));
    assert!(!alone.is_empty());
    // Four sections, of which one holds the program (VDEX of Android 12).
    let mut vdex = b"vdex027\0\x04\0\0\0".to_vec();
    vdex.extend([0; 48]);
    vdex.extend(&program);
    vdex.extend([0; 9]);
    let found = read_as("oat/arm64/base.vdex", vdex.clone(), &limits(false));
    assert_eq!(said(&found), alone);
    assert!(found.program_read && !found.partly_read);
    // The old form changes calls, which then do not name what they call.
    let odex = [&b"dey\n036\0"[..], &[0; 32], &program].concat();
    let found = read_as("base.odex", odex, &limits(false));
    assert_eq!(said(&found), alone);
    assert!(found.partly_read);
    // A program in the compact form, and one that is cut off.
    let compact = [&vdex[..60], b"cdex001\0", &[0; 100]].concat();
    for bytes in [compact, vdex[..vdex.len() - 20].to_vec()] {
        let found = read_as("base.vdex", bytes, &limits(false));
        assert!(said(&found).is_empty() && found.partly_read);
    }
    // The app holds its program itself: there is none here.
    let found = read_as("base.vdex", vdex[..60].to_vec(), &limits(false));
    assert!(said(&found).is_empty() && !found.partly_read);
    for length in (0..vdex.len()).step_by(7) {
        read_as("base.vdex", vdex[..length].to_vec(), &limits(false));
    }
}

#[test]
fn a_file_with_several_programs_is_read_to_its_end() {
    let first = example();
    let mut data = first.bytes(Order::Little);
    let mut second = Android::default();
    let mut code = second.text(0, "RC2").to_vec();
    code.extend(second.call(0x71, CIPHER, GET, &[0]));
    code.push(RETURN);
    second.function("com/example/Second", code);
    let start = data.len();
    data.extend(second.bytes_from(Order::Little, start));
    let found = read_as("classes.dex", data, &limits(false));
    assert!(said(&found)
        .iter()
        .any(|line| line.contains("Cipher.getInstance(\"RC2\")")));
    assert!(said(&found)
        .iter()
        .any(|line| line.contains("Cipher.getInstance(\"DES/ECB/PKCS5Padding\")")));
}

#[test]
fn repair_archive_many_calls_share_the_dex_work_limit() {
    let mut app = Android::default();
    let mut code = app.call(0x71, DIGEST, GET, &[0]).repeat(60_000);
    code.push(RETURN);
    app.function("example/Own", code);
    let start = crate::worktime::used();
    let found = read_as("classes.dex", app.bytes(Order::Little), &limits(false));
    assert!(found.partly_read);
    assert!(crate::worktime::used() - start < std::time::Duration::from_secs(10));
}

#[test]
fn repair_formats_bad_dex_method_names_and_types_are_reported() {
    let bytes = sample();
    assert!(!read_as("classes.dex", bytes.clone(), &limits(false)).partly_read);
    for field in [60, 68] {
        let mut data = bytes.clone();
        let first = u32::from_le_bytes(data[field..field + 4].try_into().unwrap()) as usize;
        data[first..first + 4].fill(0xff);
        assert!(read_as("classes.dex", data, &limits(false)).partly_read);
    }
}

#[test]
fn a_program_that_states_much_ends_quickly() {
    let started = crate::worktime::used();
    // Very many classes that all have the same functions, and a function with
    // very many ways to its call.
    let mut app = Android::default();
    let mut code = Vec::new();
    for _ in 0..60_000 {
        // if-eqz v5, to the next instruction but one; a copy
        code.extend([0x0538, 3, 0x1007]);
    }
    code.extend(app.call(0x71, CIPHER, GET, &[0]));
    code.push(RETURN);
    app.function("com/example/Own", code);
    let mut data = app.bytes(Order::Little);
    let found = read_as("classes.dex", data.clone(), &limits(false));
    assert!(found.partly_read);
    // The table of classes is stated to be the whole file.
    let count = (data.len() as u32 - 0x100) / 32;
    data[96..100].copy_from_slice(&count.to_le_bytes());
    data[100..104].copy_from_slice(&0x70u32.to_le_bytes());
    read_as("classes.dex", data, &limits(false));
    assert!(
        (crate::worktime::used() - started).as_secs() < 20,
        "{:?}",
        crate::worktime::used() - started
    );
}

#[test]
fn a_text_that_begins_like_a_program_is_none() {
    for text in ["dex\nnotes about dexterity\n", "dex\n03\0", "dex\n035\n"] {
        let found = read_as("notes", text.as_bytes().to_vec(), &limits(false));
        assert!(!found.program_read, "{text}");
        assert!(found.assets.is_empty());
    }
}

#[test]
fn a_program_of_ios_is_said_to_be_one_and_when_it_is_encrypted() {
    let plain = mac(Order::Little, true, 0x0100_000C, &["CC_MD5"], b"");
    let found = read_as("App", plain.clone(), &limits(false));
    assert!(!found.partly_read);
    let context = |found: &crate::model::Found| {
        found.assets[0].occurrences[0]
            .context
            .clone()
            .unwrap_or_default()
    };
    assert!(context(&found).contains("macOS"), "{}", context(&found));
    // Two more commands behind the others: for which system, and the part
    // that is encrypted.
    let add = |encrypted: u32| {
        let mut data = plain.clone();
        let count = u32::from_le_bytes(data[16..20].try_into().unwrap());
        let size = u32::from_le_bytes(data[20..24].try_into().unwrap());
        let mut more = Vec::new();
        for number in [0x32, 24, 2, 0, 0, 0, 0x2C, 24, 0, 0, encrypted, 0] {
            more.extend(u32::to_le_bytes(number));
        }
        data[16..20].copy_from_slice(&(count + 2).to_le_bytes());
        data[20..24].copy_from_slice(&(size + 48).to_le_bytes());
        let end = 32 + size as usize;
        data.get_mut(end..end + 48)
            .expect("room behind the commands")
            .copy_from_slice(&more);
        read_as("App", data, &limits(false))
    };
    let open = add(0);
    assert!(context(&open).contains("(iOS, "), "{}", context(&open));
    assert!(!open.partly_read);
    let closed = add(1);
    assert!(context(&closed).contains("its code is encrypted"));
    assert!(closed.partly_read);
}
