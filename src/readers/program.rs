//! Compiled programs and libraries: which cryptography they can call, and
//! which is built into them, without running them.
//!
//! A program says in its own tables which libraries it is linked with and
//! which functions it takes from them. A library that was built into it
//! leaves its version as a text, and the functions it brought along where the
//! names were not taken out. Each of these is said for what it is: "can
//! call" is what the program is able to do, not what it does, and "is built
//! in" is what lies in the file, not what is run.
//!
//! What is not seen: a library that a program loads by itself while it runs,
//! an algorithm behind a function that takes it as a value (that is said as
//! chosen at run time), and code without any name. In a program in which no
//! name tells an algorithm, and with `--deep` in every one, the fixed tables
//! of algorithms are looked for: they show some of it.
//!
//! Only tables are read, by ranges, never the file as a whole but for the
//! data between them, in which the version texts stand. Each number of the
//! file is checked against its size before anything is reserved for it.

mod class;
#[cfg(test)]
mod class_tests;
mod dex;
#[cfg(test)]
pub(crate) mod dex_tests;
mod elf;
mod golang;
mod holders;
mod known;
mod macho;
mod module;
mod older;
mod part;
mod pe;
#[cfg(target_os = "linux")]
pub(crate) mod running;
mod tables;
#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::calling;
mod wording;

use regex::bytes::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::LazyLock;

use self::holders::Holders;
use self::part::Part;
use super::code::classes::ByName;
use super::code::native;
use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::functions::Library;
use crate::knowledge::{functions, names};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, Function, LibraryAsset, Occurrence,
    ProtocolAsset, ProtocolType, ScanFacts, Unread,
};
use crate::parse::{looks_like_text, pem::find, shown};

/// What it looks for.
pub const ABOUT: &str = "Compiled programs and libraries (ELF for every processor, Windows, \
     macOS and iOS, Android, static libraries, compiled Java, also inside JAR, WAR, EAR, APK, \
     AAB and IPA): the cryptographic \
     libraries they are linked with, the functions they can call and the libraries built into \
     them. Whether they ever use one is not known. With --deep also the fixed tables of AES, \
     DES, Blowfish, MD5, SHA-1 and SHA-2. Off with --no-programs.";

/// The property of an entry that was found in a compiled program, and its
/// value.
pub const FOUND_BY: &str = "found.by";
/// See [`FOUND_BY`].
pub const PROGRAM: &str = "compiled program";
/// The property of a library that its own project no longer repairs.
pub const SUPPORT: &str = "library.support";
/// See [`SUPPORT`].
pub const ENDED: &str = "ended";
/// The property of a library with the number in the name of its file, where
/// that is not its version.
pub const FILE_NUMBER: &str = "library.fileNumber";
/// The property of a library with the SHA-256 of its file, or with
/// [`SEVERAL`].
pub const FILE_HASH: &str = "library.sha256";
/// The value of [`FILE_HASH`] when files that differ are the same library.
pub const SEVERAL: &str = "several files that differ";

/// The words for an algorithm that is decided on while a program runs.
pub const AT_RUN_TIME: &str = "chosen at run time";

/// Why an algorithm is not known that a function takes as a value.
const NOT_NAMED: &str = "the function takes its algorithm as a value while the program runs, and \
     the tables of the file do not say which one";

/// Between a mode and the ciphers that it can be used with, in the name of an
/// algorithm of which only the mode is known.
const AROUND: &str = " around ";

/// CFB whose segments may have any size: it is an argument, which is not read
/// in a compiled program.
const OPEN_CFB: &str = "CFB with segments of a size that is not known,";

/// Why such an algorithm is not known.
const CIPHER_NOT_TOLD: &str = "the file names the mode, and not with which cipher it is used";

/// What a report says about the programs that were read; `None` when there
/// was none.
#[must_use]
pub fn statement(facts: &ScanFacts) -> Option<String> {
    let python = facts.programs_not_read.get(older::PYTHON).map(|count| {
        format!(
            "Compiled Python was not read for the cryptography that it names or calls ({count} \
             {}).",
            if *count == 1 { "file" } else { "files" }
        )
    });
    if facts.program_files == 0 {
        return python;
    }
    let deep = facts.options.get("deep").is_some_and(|deep| deep == "true");
    let mut text = format!(
        "Compiled programs: {} {} read, by the names in their tables only. They say what a \
         program can call and what is built in, not what it uses. What a program loads while it \
         runs is not seen. Code without a name is looked for by the fixed tables of algorithms, \
         {}.",
        facts.program_files,
        if facts.program_files == 1 {
            "file was"
        } else {
            "files were"
        },
        if deep {
            "in every file"
        } else {
            "in a file where no name tells an algorithm"
        }
    );
    let kinds: Vec<String> = facts
        .programs_not_read
        .iter()
        .filter(|(kind, _)| *kind != older::PYTHON)
        .map(|(kind, count)| format!("{kind}: {count}"))
        .collect();
    if !kinds.is_empty() {
        text.push_str(&format!(
            " Programs of other kinds were not taken apart, only searched for the version texts of \
             libraries ({}).",
            kinds.join(", ")
        ));
    }
    if let Some(python) = python {
        text.push(' ');
        text.push_str(&python);
    }
    Some(text)
}

/// The longest name of a function, a library or a class that is read.
const MOST_NAME: usize = 256;
/// The most libraries of one program.
const MOST_LIBRARIES: usize = 4096;
/// The most names looked at in one Windows program.
const MOST_NAMES: u64 = 500_000;
/// The most members of a static library.
const MOST_MEMBERS: usize = 200_000;
/// The most bytes that are gone through for texts in one file.
const MOST_DATA: u64 = 256 * 1024 * 1024;
/// How many bytes of the data are read at once.
const PIECE: u64 = 1024 * 1024;
/// Parts of the data that are nearer to each other are read together.
const NEAR: u64 = 4096;
/// The most names kept for one algorithm in one file.
const MOST_KEPT: usize = 64;

/// How an algorithm was found in a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum How {
    /// A function for it is taken from a library
    Imported,
    /// A call names it, or a class for it
    Called,
    /// A function or a class for it is in the file
    Own,
    /// A text of the library says so
    Text,
    /// Its fixed table is in the file
    Table,
    /// Its name is a text in the file, and no call was seen that is given it
    Listed,
    /// A module of the Linux kernel states that it provides it
    Stated,
}

#[derive(Debug)]
struct Find {
    spec: AlgorithmSpec,
    functions: BTreeSet<Function>,
    names: BTreeSet<String>,
    library: Option<&'static str>,
    at: Option<u64>,
}

/// The text of a library that a file holds.
struct Text {
    at: u64,
    text: String,
    /// Whether the library itself is in the file, and not only its name
    itself: bool,
}

/// What the tables of one file say.
struct Tables {
    custom: crate::knowledge::custom::Functions,
    /// The kind of program, in words
    kind: String,
    /// The parts of the file in which texts may stand, by place and size
    data: Vec<(u64, u64)>,
    /// The parts with the names of the functions of a program in Go. They are
    /// large, and nothing else is looked for in them.
    named: Vec<(u64, u64)>,
    libraries: BTreeMap<String, known::Linked>,
    /// Whose file the function is taken from that is looked at, where the
    /// table of imports says so
    from: Option<known::Provider>,
    /// The tables of a library that stand in the file, by their names
    copied: BTreeSet<String>,
    /// The name that the file gives itself, for a library
    own_name: Option<String>,
    built_in: BTreeMap<(&'static str, String), Text>,
    finds: BTreeMap<(How, String), Find>,
    /// Ciphers that a mode or a padding can be put around
    ciphers: BTreeSet<(How, &'static str)>,
    /// Modes and paddings by a name of their own, with these names
    modes: BTreeMap<(How, &'static str), BTreeSet<String>>,
    /// Functions for one version of TLS: whether it is DTLS, the version,
    /// and whether the functions are in the file
    versions: BTreeMap<(bool, &'static str, bool), BTreeSet<String>>,
    /// Protocols that it can speak in a version that it decides on while it
    /// runs, each with a function that says so
    speaks: BTreeMap<&'static str, String>,
    /// The largest table that is read
    most_bytes: u64,
    /// Names looked at so far
    names: u64,
    /// Libraries looked at so far
    linked: usize,
    symbols_read: bool,
    /// Whether something could not be read or was left out
    cut: bool,
    /// Whether the file is a program that this reader takes apart
    taken_apart: bool,
    /// The SHA-256 of the file, when it is a known library
    sha256: Option<String>,
}

/// The algorithms of the table of functions, read once.
static SPECS: LazyLock<HashMap<&'static str, (AlgorithmSpec, String)>> = LazyLock::new(|| {
    let mut specs = HashMap::new();
    let rows = functions::all().map(|(_, row)| row);
    for row in rows.chain(known::FUNCTIONS) {
        specs.entry(row.algorithm).or_insert_with(|| {
            let spec = row.spec();
            let slug = spec.slug();
            (spec, slug)
        });
    }
    specs
});

/// The length of the longest function that is known by its name.
static LONGEST: LazyLock<usize> = LazyLock::new(|| {
    functions::all()
        .map(|(name, _)| name.len())
        .max()
        .unwrap_or(0)
});

/// The beginnings of the functions that take their algorithm as a value.
const BY_VALUE: &[&str] = &[
    "BCrypt", "CC", "Crypt", "EVP_", "NCrypt", "PK11_", "g_", "gcry_", "gnutls_", "mbedtls_",
    "nettle_",
];

impl Tables {
    fn new(most_bytes: u64) -> Self {
        Self {
            custom: Default::default(),
            kind: String::new(),
            data: Vec::new(),
            named: Vec::new(),
            libraries: BTreeMap::new(),
            from: None,
            copied: BTreeSet::new(),
            own_name: None,
            built_in: BTreeMap::new(),
            finds: BTreeMap::new(),
            ciphers: BTreeSet::new(),
            modes: BTreeMap::new(),
            versions: BTreeMap::new(),
            speaks: BTreeMap::new(),
            most_bytes,
            names: 0,
            linked: 0,
            symbols_read: false,
            cut: false,
            taken_apart: true,
            sha256: None,
        }
    }

    /// Whether no name in the file tells an algorithm: no function and no
    /// class that it calls or holds. A library that it is linked with, the
    /// text with the version of one that is built in, a version of TLS and
    /// the name of an algorithm in a text say nothing of the other code in
    /// it, and neither does a function that is given its algorithm at run
    /// time.
    fn names_no_algorithm(&self) -> bool {
        !self.finds.iter().any(|((how, _), find)| {
            matches!(how, How::Imported | How::Called | How::Own)
                && find.spec.label.as_deref() != Some(AT_RUN_TIME)
        })
    }

    /// Whether an algorithm was found by its fixed table.
    fn has_fixed_tables(&self) -> bool {
        self.finds.keys().any(|(how, _)| *how == How::Table)
    }

    /// Something is not as the format has it. The words are for whoever
    /// reads this code; the report says that the file was read in part.
    fn damaged(&mut self, _why: &str) {
        self.cut = true;
    }

    /// A limit ended the reading.
    fn too_long(&mut self) {
        self.cut = true;
    }

    fn find(
        &mut self,
        how: How,
        (spec, slug): (&AlgorithmSpec, &str),
        function: Option<Function>,
        name: &str,
        library: Option<&'static str>,
    ) {
        let find = self
            .finds
            .entry((how, slug.to_string()))
            .or_insert_with(|| Find {
                spec: spec.clone(),
                functions: BTreeSet::new(),
                names: BTreeSet::new(),
                library,
                at: None,
            });
        find.functions.extend(function);
        if find.library != library {
            // Functions of two libraries for one algorithm.
            find.library = None;
        }
        if find.names.len() < MOST_KEPT {
            find.names.insert(name.to_string());
        }
    }

    /// An algorithm by a name that this tool reads.
    fn algorithm(&mut self, how: How, algorithm: &str, function: Option<Function>, name: &str) {
        let spec = names::parse(algorithm)
            .unwrap_or_else(|| AlgorithmSpec::unknown(shown(algorithm, 100)));
        let slug = spec.slug();
        self.find(how, (&spec, &slug), function, name, None);
    }

    /// An algorithm that a module of the Linux kernel states to provide, by
    /// the name that the kernel has for it.
    fn stated(&mut self, spec: &AlgorithmSpec, name: &str) {
        self.find(How::Stated, (spec, &spec.slug()), None, name, None);
    }

    /// Leave out the bare texts for algorithms that the module states.
    fn listed_once(&mut self) {
        let stated: BTreeSet<String> = self
            .finds
            .keys()
            .filter(|(how, _)| *how == How::Stated)
            .map(|(_, slug)| slug.clone())
            .collect();
        self.finds
            .retain(|(how, slug), _| *how != How::Listed || !stated.contains(slug));
    }

    /// A call whose algorithm is decided while the program runs.
    fn at_run_time(&mut self, class: &str, name: &str) {
        let name = if class.is_empty() {
            name.to_string()
        } else {
            called(class, name)
        };
        let spec = AlgorithmSpec::unknown(AT_RUN_TIME);
        let slug = spec.slug();
        self.find(How::Called, (&spec, &slug), None, &name, None);
    }

    /// A library that the file is linked with.
    fn library(&mut self, name: &str) {
        self.linked += 1;
        if let Some(known) = known::library(name).or_else(|| known::by_its_name(name)) {
            let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
            let file = shown(file, 100);
            // Windows does not tell capital letters from small ones: a file
            // that is written in both ways is one library.
            let there = |other: &String| other.eq_ignore_ascii_case(&file);
            if !self.libraries.keys().any(there) {
                self.libraries.insert(file, known);
            }
        }
    }

    /// The name that the file gives itself, for a library.
    fn own_name(&mut self, name: &str) {
        if self.own_name.is_none() {
            self.own_name = Some(name.to_string());
        }
    }

    /// A function by its name, whether taken from a library or in the file.
    fn function(&mut self, how: How, name: &str) -> bool {
        if name.len() <= *LONGEST && !known::is_shared(name) {
            let row = functions::function(name)
                .or_else(|| known::function(name))
                .map(|row| (row, row.function))
                .or_else(|| known::table(name));
            if let Some((row, function)) = row {
                if let Some((spec, slug)) = SPECS.get(row.algorithm) {
                    let library = match self.from {
                        Some(known::Provider::Library(library)) => Some(library),
                        // Many libraries have functions with these names.
                        Some(known::Provider::NotKnown) if row.library == Library::Libmd => None,
                        _ => Some(row.library.as_str()),
                    };
                    self.find(how, (spec, slug), function, name, library);
                    if let Some(second) = functions::second(name) {
                        let slug = second.slug();
                        self.find(how, (&second, &slug), function, name, library);
                    }
                    return true;
                }
            }
            if name.ends_with("_method") {
                if let Some((datagrams, version)) = known::tls_version(name) {
                    self.versions
                        .entry((datagrams, version, how == How::Own))
                        .or_default()
                        .insert(name.to_string());
                    return true;
                }
            }
        }
        self.custom_function(how, name)
    }

    fn custom_function(&mut self, how: How, name: &str) -> bool {
        let Some(spec) = self.custom.get(name).cloned() else {
            return false;
        };
        let slug = spec.slug();
        self.find(how, (&spec, &slug), None, name, None);
        true
    }

    /// A function that a Windows program takes from a file: its table of
    /// imports says from which one, so the library is not told by the name of
    /// the function.
    fn import_from(&mut self, file: &str, name: &str) {
        self.from = Some(known::provider(file));
        self.import(name);
        self.from = None;
    }

    /// A function that the file takes from a library.
    fn import(&mut self, name: &str) {
        if self.function(How::Imported, name) {
            return;
        }
        let by_value = BY_VALUE.iter().any(|start| name.starts_with(start))
            && (functions::text_at(name).is_some()
                || functions::constant_at(name).is_some()
                || known::by_value(name));
        if by_value {
            self.at_run_time("", name);
        }
    }

    /// A function that is in the file.
    fn own(&mut self, name: &str) {
        self.function(How::Own, name);
    }

    /// Something that is no function, in the table of names for the loader. A
    /// program has the tables of a library there as its own: the loader copies
    /// them into it. The library has them too, and is not linked with itself.
    fn copied(&mut self, name: &str) {
        if known::table(name).is_some() {
            self.copied.insert(name.to_string());
        }
    }

    /// Take the tables that were copied for what they are, when the libraries
    /// are known.
    fn settle_copied(&mut self) {
        let copied = std::mem::take(&mut self.copied);
        let nettle = functions::Library::Nettle.as_str();
        if self.libraries.values().any(|of| of.library == nettle) {
            for name in &copied {
                self.import(name);
            }
        }
    }

    /// A class of .NET from elsewhere that the file names.
    fn class(&mut self, space: &str, name: &str) {
        if let Some(says) = known::dotnet_class(space, name) {
            self.by_name(How::Called, says, false, &format!("{space}.{name}"));
        }
    }

    /// A class of Java from elsewhere that a class of the file names. `plain`
    /// where its objects are made without an argument.
    fn java_class(&mut self, name: &str, own: Option<&str>, plain: bool) {
        // A library that puts its own modes together has any cipher in them.
        let inside = own.is_some_and(known::is_bouncy_castle);
        match known::java_class(name) {
            Some(ByName::Around(_) | ByName::Segment) if inside => {}
            Some(says) => self.by_name(How::Called, says, plain, &name.replace('/', ".")),
            None => {}
        }
    }

    /// The class of Java that the file holds.
    fn own_class(&mut self, name: &str) {
        match known::java_class(name) {
            // The code of a mode for every cipher is no use of one.
            Some(ByName::Around(_) | ByName::Segment) | None => {}
            Some(says) => self.by_name(How::Own, says, false, &name.replace('/', ".")),
        }
    }

    /// What a class stands for.
    fn by_name(&mut self, how: How, says: ByName, plain: bool, name: &str) {
        match says {
            ByName::One(algorithm) => self.algorithm(how, algorithm, None, name),
            ByName::Used(algorithm, function) => {
                self.algorithm(how, algorithm, Some(function), name);
            }
            ByName::Rounds(algorithm, _) if plain => self.algorithm(how, algorithm, None, name),
            ByName::Rounds(_, open) => self.algorithm(how, open, None, name),
            ByName::Cipher(algorithm) => {
                self.algorithm(how, algorithm, None, name);
                self.ciphers.insert((how, algorithm));
            }
            ByName::Around(mode) => self.mode(how, mode, name),
            ByName::Segment => self.mode(how, OPEN_CFB, name),
        }
    }

    /// A mode or a padding, until all names of the file were read.
    fn mode(&mut self, how: How, mode: &'static str, name: &str) {
        self.modes
            .entry((how, mode))
            .or_default()
            .insert(name.to_string());
    }

    /// Give each mode the cipher that it is used with, when all names of the
    /// file were read. Where the file names one cipher that fits, it is that
    /// one. Of several, or of none, the file does not say which.
    fn settle_modes(&mut self) {
        for ((how, mode), names) in std::mem::take(&mut self.modes) {
            let padding = ["PKCS1-1.5", "OAEP", "PSS"].contains(&mode);
            let fits: Vec<&str> = self
                .ciphers
                .iter()
                .filter(|(of, cipher)| *of == how && padding == ["RSA", "ElGamal"].contains(cipher))
                .map(|(_, cipher)| *cipher)
                .collect();
            let whole = match fits.as_slice() {
                // As in source code: the cipher without a mode.
                [cipher] if mode == OPEN_CFB => (*cipher).to_string(),
                [cipher] => format!("{cipher}-{mode}"),
                [] => format!("{mode}{AROUND}a cipher that is not named"),
                [one, two] => format!("{mode}{AROUND}{one} or {two}"),
                [one, two, three] => format!("{mode}{AROUND}{one}, {two} or {three}"),
                more => format!("{mode}{AROUND}one of {} ciphers", more.len()),
            };
            for name in names {
                self.algorithm(how, &whole, None, &name);
            }
        }
    }

    /// A call that stands for one algorithm.
    fn call(&mut self, class: &str, name: &str, algorithm: &str) {
        self.algorithm(How::Called, algorithm, None, &called(class, name));
    }

    /// A name of an algorithm that stands in the file, for which no call was
    /// seen.
    fn only_named(&mut self, text: &str) {
        if names::parse(text).is_some_and(|spec| spec.family != Family::Unknown) {
            self.algorithm(How::Listed, text, None, text);
        }
    }

    /// A call that is given the name of its algorithm.
    fn named(&mut self, class: &str, name: &str, text: &str) {
        let text = shown(text, 100);
        let known = names::parse(&text).is_some_and(|spec| spec.family != Family::Unknown);
        // A key made of bytes may be given any name.
        if !known && known::java_call(class, name) == Some(known::Call::MayName) {
            return;
        }
        let function = match class.rsplit('/').next() {
            Some("MessageDigest") => Some(Function::Digest),
            Some("Mac") => Some(Function::Tag),
            Some("KeyGenerator" | "KeyPairGenerator") => Some(Function::Keygen),
            Some("SecretKeyFactory" | "KeyAgreement" | "KDF") => Some(Function::Keyderive),
            _ => None,
        };
        let call = format!("{}(\"{text}\")", called(class, name));
        self.algorithm(How::Called, &text, function, &call);
    }
}

/// A call as it is written in Java.
fn called(class: &str, name: &str) -> String {
    let class = class.rsplit('/').next().unwrap_or(class);
    if name == "<init>" {
        format!("new {class}")
    } else {
        format!("{class}.{name}")
    }
}

/// What a file is, by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Elf,
    MachO,
    SeveralMachO,
    Class,
    /// A program for Android
    Dex,
    /// The programs of an app as the Android runtime keeps them
    KeptDex,
    /// A static library
    Archive,
    /// A program that starts with `MZ`
    Dos,
}

fn format(head: &[u8]) -> Option<Format> {
    if elf::is(head) {
        Some(Format::Elf)
    } else if head.starts_with(ARCHIVE) {
        Some(Format::Archive)
    } else if head.starts_with(b"MZ") || head.starts_with(b"ZM") {
        Some(Format::Dos)
    } else if macho::is(head) {
        Some(Format::MachO)
    } else if macho::is_several(head) {
        Some(Format::SeveralMachO)
    } else if class::is(head) {
        Some(Format::Class)
    } else if dex::is(head) {
        Some(Format::Dex)
    } else if dex::is_kept(head) {
        Some(Format::KeptDex)
    } else {
        None
    }
}

/// Whether a file in a static library is read with the library: an object
/// file, also of a kind that is not taken apart, or the short form that
/// stands for one function of a DLL ("PE Format" of Microsoft, "Import
/// Library Format"). Every other file in it is one of its own.
pub(crate) fn is_object(head: &[u8], size: u64) -> bool {
    matches!(
        format(head),
        Some(Format::Elf | Format::MachO | Format::SeveralMachO)
    ) || older::kind(head, size).is_some()
        || head.starts_with(&[0, 0, 0xFF, 0xFF])
}

/// How a static library starts.
const ARCHIVE: &[u8] = b"!<arch>\n";
/// How a static library starts that holds the names of its members only.
const THIN: &[u8] = b"!<thin>\n";

/// Read one file. Files that are no programs are passed over.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !cx.limits.programs {
        return Ok(());
    }
    if let Some(tables) = look(view, cx, out)? {
        let rel = view.rel().to_string();
        entries(&rel, cx, tables, out);
    }
    Ok(())
}

/// What the tables of a file say; `None` for one that is no program and in
/// which nothing else is to be looked for.
fn look(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<Option<Tables>> {
    let size = view.size();
    let head = view.head();
    if older::python(view.rel(), head) {
        // No library is built into it, so it is not searched for their
        // version texts: one that it holds is only compared or shown.
        out.not_taken_apart = Some(older::PYTHON);
        out.partly_read = true;
        return Ok(None);
    }
    let format = format(head);
    let bytecode = older::bytecode(head);
    let text = format.is_none() && bytecode.is_none() && looks_like_text(head);
    if text && !head.starts_with(THIN) {
        return Ok(None);
    }
    let head = head.get(..head.len().min(512)).unwrap_or(head).to_vec();
    let mut tables = Tables::new(cx.limits.max_file_bytes);
    tables.custom = cx.limits.functions.clone();
    let mut part = Part::whole(view);
    let older = match format {
        Some(Format::Archive) => members(&mut part, &mut tables)?,
        Some(format) => one(&mut part, format, &head, &mut tables)?,
        None if head.starts_with(THIN) => Some("static library without its members"),
        None => bytecode.or_else(|| older::kind(&head, size)),
    };
    let program = format.is_some() || older.is_some();
    if format.is_some() && !tables.taken_apart {
        // Nothing of a program: a text that starts like one, or data for a
        // debugger.
        return Ok(None);
    }
    if let Some(kind) = older {
        tables.kind = kind.to_string();
        tables.data = vec![(0, size)];
        tables.cut = true;
        out.not_taken_apart = Some(kind);
    }
    let mut ranges = Vec::new();
    if program {
        // The texts of a program for Java are read with its calls.
        if !matches!(format, Some(Format::Class | Format::Dex | Format::KeptDex)) {
            ranges = joined(std::mem::take(&mut tables.data), part.size());
            texts(&mut part, &ranges, &mut tables)?;
            tables.listed_once();
        }
        tables.settle_modes();
        out.program_read = true;
    }
    // A program in which no name tells an algorithm can still have one in
    // it, from code whose names were taken out. Then its fixed tables are all
    // that is left.
    let nameless = tables.names_no_algorithm() && !ranges.is_empty();
    // Firmware without a header has the same tables as the program in it.
    if cx.limits.deep && format != Some(Format::Class) {
        let whole = [(0, part.size())];
        fixed_tables(&mut part, &whole, &mut tables, program)?;
    } else if nameless {
        fixed_tables(&mut part, &ranges, &mut tables, program)?;
    }
    if nameless && tables.has_fixed_tables() {
        out.not_understood = Some(Unread::Nameless);
    }
    if holders::itself(part.rel(), &tables).is_some() {
        tables.sha256 = part.sha256()?;
    }
    out.partly_read |= tables.cut && program;
    Ok(Some(tables))
}

/// Read one program that is no static library. Returns the words for an
/// older kind that is not taken apart.
fn one(
    part: &mut Part<'_>,
    format: Format,
    head: &[u8],
    out: &mut Tables,
) -> Result<Option<&'static str>> {
    let before = out.data.len();
    out.symbols_read = false;
    match format {
        Format::Elf => {
            elf::read(part, out)?;
            out.settle_copied();
        }
        Format::MachO => macho::read(part, out)?,
        Format::Class => class::read(part, out)?,
        Format::Dex => dex::read(part, out)?,
        Format::KeptDex => {
            for (offset, size) in dex::kept(part, out)? {
                let mut inner = part.inner(offset, size);
                one(&mut inner, Format::Dex, &[], out)?;
            }
            out.kind = "Android program (kept by the runtime)".to_string();
            return Ok(None);
        }
        Format::SeveralMachO => {
            let mut kinds = Vec::new();
            for (offset, size) in macho::several(part, out)? {
                let mut inner = part.inner(offset, size);
                one(&mut inner, Format::MachO, &[], out)?;
                kinds.push(std::mem::take(&mut out.kind));
            }
            kinds.dedup();
            out.kind = kinds.join(" and ");
            // The parts have counted their places from the start of the file.
            return Ok(None);
        }
        Format::Dos => match pe::kind(part, head)? {
            Some(pe::Kind::Portable(at)) => pe::read(part, at, out)?,
            Some(pe::Kind::Older(label)) => return Ok(Some(label)),
            None => {
                out.taken_apart = false;
                return Ok(None);
            }
        },
        Format::Archive => {}
    }
    let size = part.size();
    for (offset, length) in out.data.iter_mut().skip(before) {
        *length = (*length).min(size.saturating_sub(*offset));
        *offset = part.in_file(*offset);
    }
    Ok(None)
}

/// Read the members of a static library that are programs. Returns the words
/// for a library of which no member could be taken apart.
fn members(part: &mut Part<'_>, out: &mut Tables) -> Result<Option<&'static str>> {
    let mut at = ARCHIVE.len() as u64;
    let mut kinds = BTreeSet::new();
    let mut count = 0usize;
    let mut left_out = None;
    while at < part.size() {
        count += 1;
        if count > MOST_MEMBERS {
            out.too_long();
            break;
        }
        // A name, five numbers and an end mark, all as text.
        let Some(header) = part.entry(at, 60)? else {
            // A line feed may stand behind the last member.
            if part.size() - at > 1 {
                out.damaged("the header of a member is cut off");
            }
            break;
        };
        let size = header
            .get(48..58)
            .and_then(|size| std::str::from_utf8(size).ok())
            .and_then(|size| size.trim_end().parse::<u64>().ok());
        let (Some(size), Some(b"`\n")) = (size, header.get(58..60)) else {
            out.damaged("the header of a member is not as the format has it");
            break;
        };
        let start = at.saturating_add(60);
        if start.saturating_add(size) > part.size() {
            out.damaged("a member is cut off");
        }
        // BSD writes a long name in front of the content.
        let long = header
            .get(..16)
            .and_then(|name| name.strip_prefix(b"#1/"))
            .and_then(|length| std::str::from_utf8(length).ok())
            .and_then(|length| length.trim_end().parse::<u64>().ok())
            .unwrap_or(0)
            .min(size);
        let mut inner = part.inner(start.saturating_add(long), size - long);
        let head = inner.up_to(0, 64)?;
        match format(&head) {
            Some(format @ (Format::Elf | Format::MachO | Format::SeveralMachO)) => {
                one(&mut inner, format, &head, out)?;
                kinds.insert(std::mem::take(&mut out.kind));
            }
            _ => {
                left_out = left_out.or_else(|| older::kind(&head, inner.size()));
            }
        }
        // The next member starts at an even place.
        at = start.saturating_add(size).saturating_add(size & 1);
    }
    // Only a library of programs is one: packages of Debian have the same
    // form.
    out.taken_apart = !kinds.is_empty() || left_out.is_some();
    if let Some(kind) = left_out {
        if kinds.is_empty() {
            return Ok(Some(match kind {
                older::LLVM => "static library of LLVM bitcode",
                older::WASM => "static library of WebAssembly objects",
                _ => "static library of COFF or older objects",
            }));
        }
        kinds.insert(format!("{kind}, which is not taken apart"));
        out.cut = true;
    }
    out.kind = format!(
        "static library, {}",
        kinds.into_iter().collect::<Vec<_>>().join(" and ")
    );
    Ok(None)
}

/// The parts of the file in which texts may stand, in order, each byte once.
fn joined(mut parts: Vec<(u64, u64)>, size: u64) -> Vec<(u64, u64)> {
    parts.sort_unstable();
    let mut joined: Vec<(u64, u64)> = Vec::new();
    for (start, length) in parts {
        let end = start.saturating_add(length).min(size);
        if start >= end {
            continue;
        }
        match joined.last_mut() {
            Some((_, last)) if start <= last.saturating_add(NEAR) => *last = end.max(*last),
            _ => joined.push((start, end)),
        }
    }
    joined
}

/// Go through parts of the file piece by piece. A text or a table that lies
/// across the end of a piece is seen in the next one.
fn pieces(
    part: &mut Part<'_>,
    ranges: &[(u64, u64)],
    longest: u64,
    each: &mut dyn FnMut(u64, &[u8]),
) -> Result<bool> {
    let mut left = MOST_DATA;
    for (start, end) in ranges {
        let mut at = *start;
        while at < *end {
            let data = part.up_to(at, (end - at).min(PIECE))?;
            if data.is_empty() {
                break;
            }
            let length = data.len() as u64;
            each(at, &data);
            let next = at.saturating_add(length);
            left = left.saturating_sub(length);
            if next >= *end {
                break;
            }
            if left == 0 {
                return Ok(false);
            }
            // One step back, but always forward.
            at = next.saturating_sub(longest).max(at.saturating_add(1));
        }
    }
    Ok(true)
}

/// What stands behind the first word of a name of the Linux kernel, up to the
/// end of the text: `(aes)`, `(gcm(aes))`.
static BEHIND_A_TEMPLATE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?-u)\([a-z0-9][a-z0-9_,()-]{0,94}\)\x00").ok());

/// The names of algorithms as the Linux kernel writes them, a mode around a
/// cipher or a hash (`cbc(aes)`, `rfc4106(gcm(aes))`), each a text of its own.
/// A program gives such a name to the kernel, which does the work, and a
/// module of the kernel is known by it. Only names that this tool can read
/// count: a word with brackets can be anything else too.
fn names_of_kernel(data: &[u8], from_the_start: bool, names: &mut BTreeSet<String>) {
    let Some(behind) = BEHIND_A_TEMPLATE.as_ref() else {
        return;
    };
    for found in behind.find_iter(data) {
        let before = data.get(..found.start()).unwrap_or(&[]);
        let template = before
            .iter()
            .rev()
            .take(33)
            .take_while(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
            })
            .count();
        let start = before.len().saturating_sub(template);
        // The word is whole: a text ends in front of it, or nothing is there.
        let whole = match start.checked_sub(1).and_then(|at| data.get(at)) {
            Some(before) => *before == 0,
            None => from_the_start,
        };
        if !whole || names.len() >= MOST_NAMES as usize {
            continue;
        }
        let name = data
            .get(start..found.end().saturating_sub(1))
            .and_then(|name| std::str::from_utf8(name).ok());
        if let Some(name) = name.filter(|name| !names.contains(*name)) {
            names.insert(name.to_string());
        }
    }
}

/// Look for the texts that say which library is built in, and for the names
/// that the Linux kernel gives to algorithms.
fn texts(part: &mut Part<'_>, ranges: &[(u64, u64)], out: &mut Tables) -> Result<()> {
    let mut found: Vec<(u64, known::BuiltIn)> = Vec::new();
    let mut mentioned: Vec<(u64, known::BuiltIn)> = Vec::new();
    let mut itself = false;
    let mut left = MOST_NAMES;
    let mut go = None;
    let mut of_kernel = BTreeSet::new();
    let whole = pieces(part, ranges, known::IN_BOTH_PIECES, &mut |start, data| {
        let end = start.saturating_add(data.len() as u64);
        let from_the_start = ranges.iter().any(|(from, _)| *from == start);
        let to_the_end = ranges.iter().any(|(_, to)| *to == end);
        let seen = known::built_in(data, from_the_start, to_the_end, &mut left);
        itself |= seen.itself;
        let in_file = |(at, text): (usize, known::BuiltIn)| (start.saturating_add(at as u64), text);
        found.extend(seen.found.into_iter().map(in_file));
        mentioned.extend(seen.mentioned.into_iter().map(in_file));
        go = go.or_else(|| find(data, golang::MAGIC).map(|at| start.saturating_add(at as u64)));
        names_of_kernel(data, from_the_start, &mut of_kernel);
    })?;
    if !whole || left == 0 {
        out.too_long();
    }
    // OpenSSL itself always brings its version text. Where only a sentence
    // of the program has it, the linker kept the end of the sentence for
    // both of them, as it does with texts that end in the same way.
    if itself
        && !found
            .iter()
            .any(|(_, seen)| known::is_openssl(seen.library))
    {
        let one = |(_, seen): &(u64, known::BuiltIn)| (seen.library, seen.version.clone());
        let first = mentioned.first().map(one);
        if mentioned.iter().all(|seen| Some(one(seen)) == first) {
            found.extend(mentioned.into_iter().next());
        }
    }
    for name in &of_kernel {
        for algorithm in native::of_kernel(name, 0).unwrap_or_default() {
            out.algorithm(How::Listed, &algorithm, None, name);
        }
    }
    itself |= found.iter().any(|(_, seen)| seen.part.is_some())
        || out
            .finds
            .iter()
            .any(|((how, _), find)| *how == How::Own && find.library == Some("OpenSSL"));
    let this = holders::itself(part.rel(), out).map(|(_, linked)| linked.library);
    for (at, seen) in found {
        // A program that is linked with the library was only compiled for
        // this version: the library itself is another file. What names a
        // part of the library is the library. Some files are of one of two
        // libraries ("OpenSSL or LibreSSL").
        let elsewhere = seen.part.is_none()
            && out
                .libraries
                .values()
                .any(|linked| linked.library.split(" or ").any(|of| of == seen.library));
        if elsewhere {
            continue;
        }
        let itself = !known::is_in_headers(seen.library)
            || this == Some(seen.library)
            || itself && known::is_openssl(seen.library);
        if let Some(algorithm) = seen.part.as_deref().and_then(known::part_of_openssl) {
            out.algorithm(How::Text, algorithm, None, &seen.text);
        }
        out.built_in
            .entry((seen.library, seen.version))
            .or_insert(Text {
                at,
                text: seen.text,
                itself,
            });
    }
    let Some(at) = go else {
        return Ok(());
    };
    let mut parts = std::mem::take(&mut out.named);
    parts.extend(
        ranges
            .iter()
            .map(|(start, end)| (*start, end.saturating_sub(*start))),
    );
    golang::read(part, &joined(parts, part.size()), at, out)
}

/// Look for the fixed tables of ciphers and hash functions.
fn fixed_tables(
    part: &mut Part<'_>,
    ranges: &[(u64, u64)],
    out: &mut Tables,
    program: bool,
) -> Result<()> {
    let mut found: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut before: Option<(u64, &'static str)> = None;
    let whole = pieces(part, ranges, tables::LONGEST as u64, &mut |start, data| {
        for (at, seen) in tables::find(data) {
            let at = start.saturating_add(at as u64);
            let algorithm = match seen {
                tables::Seen::Table(algorithm) => algorithm,
                tables::Seen::InFrontOf(hash) => {
                    // Those of two hashes side by side are the table of a
                    // program; one alone also stands in signed data.
                    let near = before.replace((at, hash)).is_some_and(|(last, other)| {
                        other != hash && at.abs_diff(last) <= tables::SIDE_BY_SIDE
                    });
                    if !near {
                        continue;
                    }
                    tables::RSA
                }
            };
            found.entry(algorithm).or_insert(at);
        }
    })?;
    if !whole && program {
        out.too_long();
    }
    for (algorithm, at) in found {
        out.algorithm(How::Table, algorithm, None, tables::words(algorithm));
        if let Some(spec) = names::parse(algorithm) {
            if let Some(find) = out.finds.get_mut(&(How::Table, spec.slug())) {
                find.at = Some(at);
            }
        }
    }
    Ok(())
}

/// The start of the words for an algorithm whose name stands in a program and
/// that no call was seen for.
pub(crate) const ONLY_NAMED: &str = "is only named";

/// The processor of a program in the words of CycloneDX
/// (`implementationPlatform`), when its header names one of those that the
/// list has as they are. The header of a program for ARM does not say which
/// of the listed generations it needs, and that of one for PowerPC 64 is told
/// here without its byte order: for these nothing is written.
fn platform(kind: &str) -> Option<&'static str> {
    let mut words = kind.split([',', '(', ')']).map(str::trim);
    if kind.contains(" and ") {
        return None;
    }
    words.find_map(|word| match word {
        "x86-64" => Some("x86_64"),
        "Intel 386" => Some("x86_32"),
        "IBM S/390" if kind.contains("64 bits") => Some("s390x"),
        _ => None,
    })
}

/// What is said beside AES for a class of Rijndael.
const BLOCK_NOT_SEEN: &str = " has by default, and whether the program sets another size was not \
                              seen";

/// Whether the name of a class is one of Rijndael, in .NET or Bouncy Castle.
fn is_rijndael(name: &str) -> bool {
    let class = name.rsplit('.').next().unwrap_or(name);
    ["Rijndael", "RijndaelManaged", "RijndaelEngine"].contains(&class)
}

/// Whether a name that this tool has no judgement on leaves a part of the
/// algorithm open, so that the program settles it while it runs. The others
/// (Tiger, KMAC) are told by the name of the class.
fn is_open(label: &str) -> bool {
    label == AT_RUN_TIME
        || label.contains(AROUND)
        || label.ends_with(" not known")
        || label == "SHA-512/t"
}

/// Hand over what was found: one entry for each algorithm and each library,
/// with this file as its place.
fn entries(rel: &str, cx: &Ctx<'_>, tables: Tables, out: &mut Found) {
    let kind = if tables.kind.is_empty() {
        String::new()
    } else {
        format!(" ({})", tables.kind)
    };
    let own: BTreeSet<String> = tables
        .finds
        .keys()
        .filter(|(how, _)| *how == How::Own)
        .map(|(_, slug)| slug.clone())
        .collect();
    let holders = Holders {
        file: holders::itself(rel, &tables).map(|(file, linked)| {
            let place = Occurrence::at(rel).context(format!("is this library{kind}"));
            let mut asset = library_file(&file, linked, cx, true, place);
            if let Some(hash) = &tables.sha256 {
                asset = asset.with(FILE_HASH, hash.clone());
            }
            out.add(asset)
        }),
        built_in: tables
            .built_in
            .iter()
            .filter(|(_, text)| text.itself)
            .map(|((name, version), _)| (*name, library_ref(&format!("{name} {version}"))))
            .collect(),
    };
    for ((how, slug), find) in tables.finds {
        // What a static library takes from its own members is built in.
        if how == How::Imported && tables.kind.starts_with("static library") && own.contains(&slug)
        {
            continue;
        }
        // The function that begins a use, before those that go on with it. A
        // name of the kernel with ESSIV says more than the cipher in it.
        let first = find
            .names
            .iter()
            .find(|name| native::has_essiv(name))
            .or_else(|| find.names.iter().find(|name| !functions::goes_on(name)))
            .or_else(|| find.names.first())
            .cloned()
            .unwrap_or_default();
        let more = match find.names.len().saturating_sub(1) {
            0 => String::new(),
            1 => " and 1 more".to_string(),
            more if more + 1 >= MOST_KEPT => format!(" and {more} or more others"),
            more => format!(" and {more} more"),
        };
        let from = find
            .library
            .map(|library| format!(" of {library}"))
            .unwrap_or_default();
        // Rijndael with a block of another size is not AES.
        let kind = match find.names.iter().find(|name| is_rijndael(name)) {
            Some(name) if find.spec.family == Family::Aes => {
                let class = name.rsplit('.').next().unwrap_or(name);
                format!("; AES is the block of 128 bits that {class}{BLOCK_NOT_SEEN}{kind}")
            }
            _ => kind.clone(),
        };
        let context = match how {
            How::Imported => {
                format!("can call it: takes {first}{more}{from} from a library{kind}")
            }
            How::Called if find.spec.label.as_deref() == Some("not identified") => {
                format!("can call {first}{more}, algorithm not identified{kind}")
            }
            How::Called if find.spec.label.as_deref().is_some_and(is_open) => {
                format!("can call {first}{more}; the algorithm is given at run time{kind}")
            }
            How::Called => format!("can call it: names {first}{more}{kind}"),
            How::Own => format!("is built in: holds {first}{more}{kind}"),
            How::Text => format!("is built in, by the text \"{first}\"{more}{kind}"),
            How::Table => format!("is built in, by {first}{kind}"),
            How::Listed => format!(
                "{ONLY_NAMED}: holds the text \"{first}\"{more}, and no call was seen that is \
                 given it{kind}"
            ),
            How::Stated => format!(
                "provides it to the Linux kernel: the module states \"{first}\"{more}{kind}"
            ),
        };
        let mut place = Occurrence::at(rel).context(context);
        if how != How::Text && how != How::Table {
            place = place.symbol(first);
        }
        if let Some(at) = find.at {
            place = place.offset(at);
        }
        let mut asset = Asset::algorithm(find.spec, Basis::Mentioned, place);
        // An entry of its own beside the same algorithm in a certificate or
        // a setting: that one is in force, of this one it is not known.
        asset.bom_ref = asset
            .bom_ref
            .replacen("crypto/algorithm/", "crypto/program/", 1);
        let mut reason = None;
        if let AssetKind::Algorithm(algorithm) = &mut asset.kind {
            algorithm.functions = find.functions;
            if algorithm.spec.family == Family::Unknown {
                reason = match algorithm.spec.label.as_deref() {
                    Some(AT_RUN_TIME) => Some(NOT_NAMED.to_string()),
                    Some(name) if name.contains(AROUND) => Some(CIPHER_NOT_TOLD.to_string()),
                    Some(name) => names::why_not_read(name),
                    None => None,
                };
            }
        }
        if let Some(reason) = reason {
            asset = asset.with("read.reason", reason);
        }
        asset.used_directly = holders.link(how, find.library, &asset.bom_ref, out);
        asset.platform = platform(&tables.kind);
        out.add(asset.with(FOUND_BY, PROGRAM));
    }
    for ((datagrams, version, own), names) in tables.versions {
        let mut asset = protocol(rel, &kind, (datagrams, version, own), &names);
        // The functions for a version have the names of OpenSSL.
        let how = if own { How::Own } else { How::Imported };
        asset.used_directly = holders.link(how, Some(known::OPENSSL), &asset.bom_ref, out);
        out.add(asset);
    }
    for (label, name) in tables.speaks {
        let family = match label {
            "SSH" => ProtocolType::Ssh,
            _ => ProtocolType::Tls,
        };
        let says = format!("can speak {label}, in a version set while it runs: holds {name}{kind}");
        let place = Occurrence::at(rel).symbol(name).context(says);
        let mut asset = Asset::new(
            format!("crypto/program/{}", label.to_ascii_lowercase()),
            label.to_string(),
            AssetKind::Protocol(Box::new(ProtocolAsset::new(family, None::<&str>))),
            Basis::Mentioned,
            place,
        )
        .with(FOUND_BY, PROGRAM);
        asset.used_directly = holders.link(How::Own, None, &asset.bom_ref, out);
        out.add(asset);
    }
    for (file, linked) in tables.libraries {
        let place = Occurrence::at(rel)
            .symbol(file.clone())
            .context(format!("is linked with it{kind}"));
        let used_directly = holders.file.is_none();
        let to = out.add(library_file(&file, linked, cx, used_directly, place));
        if let Some(from) = &holders.file {
            out.uses(from, &to);
        }
    }
    for ((name, version), Text { at, text, itself }) in tables.built_in {
        let context = if itself {
            format!("is built in, by the text \"{text}\"{kind}")
        } else {
            format!(
                "holds the text \"{text}\": is built in, or was only there when the program was \
                 compiled{kind}"
            )
        };
        let place = Occurrence::at(rel).offset(at).context(context);
        let ended = matches!(name, "OpenSSL" | "SSLeay")
            && known::openssl_supported(&version, cx.now_unix) == Some(false);
        let title = format!("{name} {version}");
        let mut asset = library(title.clone(), &title, name, Some(version), ended, place);
        asset.used_directly = true;
        out.add(asset);
    }
}

/// The entry for a version of TLS that the program has the functions for.
fn protocol(
    rel: &str,
    kind: &str,
    (datagrams, version, own): (bool, &str, bool),
    names: &BTreeSet<String>,
) -> Asset {
    let (family, label) = match (datagrams, version) {
        (true, _) => (ProtocolType::Dtls, "DTLS"),
        (false, "2.0" | "3.0") => (ProtocolType::Tls, "SSL"),
        _ => (ProtocolType::Tls, "TLS"),
    };
    let first = names.first().cloned().unwrap_or_default();
    let how = if own {
        format!("holds {first}")
    } else {
        format!("takes {first} from a library")
    };
    let place = Occurrence::at(rel)
        .symbol(first)
        .context(format!("can speak {label} {version}: {how}{kind}"));
    let asset = Asset::new(
        format!("crypto/program/{}-{version}", label.to_ascii_lowercase()),
        format!("{label} {version}"),
        AssetKind::Protocol(Box::new(ProtocolAsset::new(family, Some(version)))),
        Basis::Mentioned,
        place,
    )
    .with(FOUND_BY, PROGRAM);
    if matches!(version, "1.2" | "1.3") {
        asset
    } else {
        asset.with(
            "protocol.weakVersion",
            format!("The program can speak {label} {version}"),
        )
    }
}

/// The entry for the file of a library.
fn library_file(
    file: &str,
    linked: known::Linked,
    cx: &Ctx<'_>,
    used_directly: bool,
    place: Occurrence,
) -> Asset {
    // Before version 1.1.0 the files for Windows had these names.
    let old_name = ["libeay32", "ssleay32"]
        .iter()
        .any(|name| file.to_ascii_lowercase().starts_with(name));
    let ended = linked.library == "OpenSSL"
        && (old_name
            || linked
                .number
                .as_deref()
                .and_then(|number| known::openssl_supported(number, cx.now_unix))
                == Some(false));
    let name = format!("{file} ({})", linked.library);
    let version = linked.version();
    let mut asset = library(name, file, linked.library, version, ended, place);
    if let Some(number) = linked.file_number() {
        asset = asset.with(FILE_NUMBER, number);
    }
    asset.used_directly = used_directly;
    asset
}

/// The identifier of a library.
pub(super) fn library_ref(name: &str) -> String {
    let name: String = name
        .chars()
        .take(100)
        .map(|c| match c.to_ascii_lowercase() {
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-') => c,
            _ => '-',
        })
        .collect();
    format!("crypto/library/{name}")
}

/// The entry for a library.
fn library(
    name: String,
    reference: &str,
    of: &str,
    version: Option<String>,
    ended: bool,
    place: Occurrence,
) -> Asset {
    let asset = Asset::new(
        library_ref(reference),
        name,
        AssetKind::Library(LibraryAsset {
            library: of.to_string(),
            version,
        }),
        Basis::Mentioned,
        place,
    )
    .with(FOUND_BY, PROGRAM);
    if ended {
        asset.with(SUPPORT, ENDED)
    } else {
        asset
    }
}

/// Whether an entry was found in a compiled program.
#[must_use]
pub fn is_from_program(asset: &Asset) -> bool {
    asset
        .properties
        .get(FOUND_BY)
        .is_some_and(|found| found == PROGRAM)
}

/// Whether an entry stands for an algorithm of programs that also has an
/// entry of its own from a file that uses it, or from source code.
#[must_use]
pub fn is_listed_twice(inv: &crate::model::Inventory, asset: &Asset) -> bool {
    is_from_program(asset)
        && asset.bom_ref.starts_with("crypto/program/")
        && ["crypto/algorithm/", "crypto/code/"].iter().any(|other| {
            let other = asset.bom_ref.replacen("crypto/program/", other, 1);
            crate::hybrids::stands_for_itself(inv, &other)
        })
}
