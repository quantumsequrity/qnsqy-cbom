//! What the names in a compiled program stand for: files of cryptographic
//! libraries, texts with the version of a library that is built in, classes
//! of .NET and Java.
//!
//! The names of functions are in [`functions`]. Here are only names that no
//! other table of this tool has. What is not known by its name gives nothing.

use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};

use crate::model::Function;
use crate::plan::support;
use crate::readers::code::classes::{self, ByName};
use crate::readers::code::dotnet_tables;

use super::wording::{is_bare, Around, BEHIND, IN_FRONT};
use crate::knowledge::functions::{self, Library, Row};

/// A cryptographic library by the name of its file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Linked {
    /// The library
    pub library: &'static str,
    /// The number in the name of the file, with dots
    pub number: Option<String>,
}

impl Linked {
    /// The version of the library, where the name of its file tells it.
    ///
    /// * OpenSSL up to 3 numbers its files by its versions. Those of 1.0.0,
    ///   1.0.1 and 1.0.2 all have the number `1.0.0` (`SHLIB_VERSION_NUMBER` in
    ///   `opensslv.h`).
    /// * Botan has the first number in the name, and the first two for its
    ///   version 1 (`configure.py`: `botan-{major}`).
    /// * With CMake the file itself of Mbed TLS, PolarSSL and liboqs has the
    ///   version in three numbers, and the name that programs ask for has one
    ///   number for the interface (`VERSION` and `SOVERSION`).
    ///
    /// Any other number counts the changes of the interface as a rule:
    /// `libgnutls.so.30` is GnuTLS 3 (manual of GNU Libtool, "Updating library
    /// version information").
    pub(super) fn version(&self) -> Option<String> {
        let number = self.number.as_deref()?;
        let parts: Vec<&str> = number.split('.').collect();
        let told = match self.library {
            OPENSSL if number == "1.0.0" => 2,
            OPENSSL if support::is_by_openssl(number) => parts.len(),
            BOTAN if parts.first() == Some(&"1") => 2,
            BOTAN => 1,
            MBED_TLS | "PolarSSL" | "liboqs" if parts.len() == 3 => 3,
            _ => return None,
        };
        Some(parts.into_iter().take(told).collect::<Vec<_>>().join("."))
    }

    /// The number of the file, where it is not known to be the version.
    pub(super) fn file_number(&self) -> Option<String> {
        self.number.clone().filter(|_| self.version().is_none())
    }
}

/// Where the files with such a name are from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum From {
    /// Any system
    Any,
    /// Windows: the name ends in `.dll` or in `.sys`
    Windows,
}

pub(super) const OPENSSL: &str = "OpenSSL";
const NSS: &str = "NSS";
const MBED_TLS: &str = "Mbed TLS";
const BOTAN: &str = "Botan";

/// The names of files without their ending and number.
const LIBRARIES: &[(&str, &str, From)] = &[
    ("libcrypto", OPENSSL, From::Any),
    ("libssl", OPENSSL, From::Any),
    ("libeay32", OPENSSL, From::Any),
    ("ssleay32", OPENSSL, From::Any),
    ("cygcrypto", OPENSSL, From::Any),
    ("cygssl", OPENSSL, From::Any),
    ("msys-crypto", OPENSSL, From::Any),
    ("msys-ssl", OPENSSL, From::Any),
    ("libgnutls", "GnuTLS", From::Any),
    // Built by the project itself: its interface for C++, and DANE.
    ("libgnutlsxx", "GnuTLS", From::Any),
    ("libgnutls-dane", "GnuTLS", From::Any),
    ("libgcrypt", "Libgcrypt", From::Any),
    ("libksba", "Libksba", From::Any),
    ("libnettle", "nettle", From::Any),
    ("libhogweed", "nettle", From::Any),
    ("libsodium", "libsodium", From::Any),
    ("libmbedcrypto", MBED_TLS, From::Any),
    ("libmbedtls", MBED_TLS, From::Any),
    ("libmbedx509", MBED_TLS, From::Any),
    ("libpolarssl", "PolarSSL", From::Any),
    ("libwolfssl", "wolfSSL", From::Any),
    ("libcyassl", "CyaSSL", From::Any),
    ("libnss3", NSS, From::Any),
    ("libnssutil3", NSS, From::Any),
    ("libsmime3", NSS, From::Any),
    ("libssl3", NSS, From::Any),
    ("libsoftokn3", NSS, From::Any),
    ("libfreebl3", NSS, From::Any),
    ("libfreeblpriv3", NSS, From::Any),
    ("nss3", NSS, From::Windows),
    ("nssutil3", NSS, From::Windows),
    ("smime3", NSS, From::Windows),
    ("ssl3", NSS, From::Windows),
    ("softokn3", NSS, From::Windows),
    ("freebl3", NSS, From::Windows),
    ("libtomcrypt", "LibTomCrypt", From::Any),
    ("libbotan", BOTAN, From::Any),
    ("libcryptopp", "Crypto++", From::Any),
    ("libcrypto++", "Crypto++", From::Any),
    ("libmcrypt", "libmcrypt", From::Any),
    ("libmhash", "mhash", From::Any),
    ("libbeecrypt", "BeeCrypt", From::Any),
    ("libmd", "libmd", From::Any),
    ("libcrypt", "crypt, for passwords", From::Any),
    ("libk5crypto", "MIT Kerberos", From::Any),
    ("libcryptsetup", "cryptsetup", From::Any),
    ("libgpgme", "GPGME", From::Any),
    ("libssh", "libssh", From::Any),
    ("libssh2", "libssh2", From::Any),
    ("liboqs", "liboqs", From::Any),
    ("libargon2", "libargon2", From::Any),
    ("libb2", "libb2", From::Any),
    ("libkcapi", "the kernel, through libkcapi", From::Any),
    ("libcommoncrypto", "CommonCrypto", From::Any),
    ("bcrypt", "Windows CNG", From::Windows),
    ("bcryptprimitives", "Windows CNG", From::Windows),
    ("ncrypt", "Windows CNG, stored keys", From::Windows),
    ("cng", "Windows CNG", From::Windows),
    ("ksecdd", "Windows CNG", From::Windows),
    ("advapi32", "Windows CryptoAPI", From::Windows),
    ("cryptsp", "Windows CryptoAPI", From::Windows),
    ("rsaenh", "Windows CryptoAPI", From::Windows),
    ("dssenh", "Windows CryptoAPI", From::Windows),
    (
        "crypt32",
        "Windows certificates and messages",
        From::Windows,
    ),
    ("schannel", "Windows Schannel", From::Windows),
    ("cryptbase", "Windows CryptoAPI", From::Windows),
    (
        "cryptnet",
        "Windows certificates and messages",
        From::Windows,
    ),
    (
        "cryptui",
        "Windows certificates and messages",
        From::Windows,
    ),
];

/// What is said of a library that is not in the table and whose name speaks
/// of cryptography.
pub(super) const NOT_KNOWN: &str = "cryptographic by its name, not known to this tool";

/// Parts of a name that speak of cryptography wherever they stand in it.
const SPEAKING_PARTS: &[&str] = &["crypt", "cipher", "openssl", "boringssl"];

/// Words that speak of cryptography only when they stand alone in a name:
/// `libfoo_tls` and `libs2n`, not `libsubtitles` and `libs2nd`.
const SPEAKING_WORDS: &[&str] = &[
    "ssl",
    "tls",
    "dtls",
    "argon2",
    "awslc",
    "bearssl",
    "blake2",
    "blake3",
    "botan",
    "cyassl",
    "gnutls",
    "hogweed",
    "ksba",
    "libressl",
    "mbedtls",
    "mbedx509",
    "nettle",
    "oqs",
    "polarssl",
    "rustls",
    "s2n",
    "secp256k1",
    "sodium",
    "wolfssl",
];

/// Whether a word is one of [`SPEAKING_WORDS`], also with `lib` in front of
/// it and with a number or the mark of an interface for C++ (`xx`, `pp`)
/// behind it.
fn speaks(word: &str) -> bool {
    [Some(word), word.strip_prefix("lib")]
        .into_iter()
        .flatten()
        .any(|word| {
            let bare = word.trim_end_matches(|c: char| c.is_ascii_digit());
            let plain = bare
                .strip_suffix("xx")
                .or_else(|| bare.strip_suffix("pp"))
                .unwrap_or(bare);
            [word, bare, plain]
                .iter()
                .any(|word| SPEAKING_WORDS.contains(word))
        })
}

/// A library that a program is linked with and that is not in the table,
/// when its name speaks of cryptography. What it can do is not known, and
/// that is said, not passed over.
pub(super) fn by_its_name(path: &str) -> Option<Linked> {
    let path = path.to_ascii_lowercase();
    let file = path.rsplit(['/', '\\']).next().unwrap_or(&path);
    let name = file
        .strip_suffix(".so")
        .or_else(|| file.split_once(".so.").map(|(name, _)| name))
        .or_else(|| file.rsplit_once('.').map(|(name, _)| name))
        .unwrap_or(file);
    let words: Vec<&str> = name.split(|c: char| !c.is_ascii_alphanumeric()).collect();
    let found = SPEAKING_PARTS.iter().any(|part| name.contains(part))
        || words.iter().any(|word| speaks(word))
        // The one name with a hyphen in it: AWS-LC.
        || words
            .windows(2)
            .any(|pair| matches!(pair, ["aws" | "libaws", "lc"]));
    found.then_some(Linked {
        library: NOT_KNOWN,
        number: None,
    })
}

/// The frameworks of Apple, by a part of their path.
const FRAMEWORKS: &[(&str, &str)] = &[
    ("/security.framework/", "Apple Security framework"),
    ("/cryptokit.framework/", "Apple CryptoKit"),
    ("/cryptotokenkit.framework/", "Apple CryptoTokenKit"),
];

/// The first of the numbers that LibreSSL gave its files. OpenSSL has not
/// reached them; some BSD systems number the files of OpenSSL on their own.
const LIBRESSL_FROM: u32 = 28;

/// The cryptographic library that a file is, by its name or its path.
pub(super) fn library(path: &str) -> Option<Linked> {
    let path = path.to_ascii_lowercase();
    if let Some((_, library)) = FRAMEWORKS.iter().find(|(part, _)| path.contains(part)) {
        return Some(Linked {
            library,
            number: None,
        });
    }
    let file = path.rsplit(['/', '\\']).next().unwrap_or(&path);
    let (library, rest) = LIBRARIES.iter().find_map(|(name, library, from)| {
        let rest = file.strip_prefix(name)?;
        // The name ends here: an ending, a number, or nothing.
        let ends = match rest.strip_prefix('-') {
            Some(behind) => behind.starts_with(|c: char| c.is_ascii_digit()),
            None => rest.is_empty() || rest.starts_with('.'),
        };
        let windows = file.ends_with(".dll") || file.ends_with(".sys");
        (ends && (*from == From::Any || windows)).then_some((*library, rest))
    })?;
    let rest = rest.strip_prefix(".so").unwrap_or(rest);
    let number: String = rest
        .trim_start_matches(['.', '-'])
        .chars()
        .take_while(|c| c.is_ascii_digit() || matches!(c, '.' | '_'))
        .map(|c| if c == '_' { '.' } else { c })
        .collect();
    let number = Some(number.trim_matches('.').to_string()).filter(|number| !number.is_empty());
    let first = number
        .as_deref()
        .and_then(|number| number.split('.').next())
        .and_then(|first| first.parse::<u32>().ok());
    let library = if library == OPENSSL && first.is_some_and(|first| first >= LIBRESSL_FROM) {
        "OpenSSL or LibreSSL"
    } else {
        library
    };
    Some(Linked { library, number })
}

/// Who a file is from that a function is taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Provider {
    /// The library that is known by the name of the file
    Library(&'static str),
    /// A file with another name
    NotKnown,
}

/// Who the file is from that the table of imports of a Windows program names.
pub(super) fn provider(file: &str) -> Provider {
    // Parts of Windows with hash functions of their own.
    if ["ntdll.dll", "cryptdll.dll"]
        .iter()
        .any(|name| name.eq_ignore_ascii_case(file))
    {
        return Provider::Library("Windows");
    }
    library(file).map_or(Provider::NotKnown, |linked| {
        Provider::Library(linked.library)
    })
}

/// Libraries of Windows that do much more than cryptography, with the
/// beginning of the names of their functions for it.
const ONLY_WITH: &[(&str, &[&str])] = &[("advapi32.dll", &["Crypt", "MD4", "MD5", "A_SHA"])];

/// The beginnings of which the name of a function must have one before its library
/// counts; `None` for a library that counts in any case.
pub(super) fn only_with(library: &str) -> Option<&'static [&'static str]> {
    ONLY_WITH
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(library))
        .map(|(_, starts)| *starts)
}

const fn row(
    library: Library,
    algorithm: &'static str,
    function: Option<Function>,
    names: &'static str,
) -> Row {
    Row {
        library,
        algorithm,
        function,
        names,
    }
}

/// Functions for cryptography that [`functions`] does not have, because its
/// names count in source code too: one of Apple that takes its hash function
/// as a value, and those of nettle that are given a cipher or a hash function.
/// A program of C calls these by a short name (`balloon`, `hmac_update`) that
/// anything may have; in a compiled program they have their whole name.
pub(super) const FUNCTIONS: &[Row] = &[
    // CommonKeyDerivation.h
    row(
        Library::CommonCrypto,
        "PBKDF2",
        Some(Function::Keyderive),
        "CCKeyDerivationPBKDF",
    ),
    // nettle 3.10.1: hmac.h, cmac.h, hkdf.h, pbkdf2.h, balloon.h, pss.h, and
    // nettle-meta.h for a table whose functions have another name
    row(
        Library::Nettle,
        "HMAC",
        Some(Function::Tag),
        "nettle_hmac_set_key nettle_hmac_update nettle_hmac_digest",
    ),
    row(
        Library::Nettle,
        "CMAC",
        Some(Function::Tag),
        "nettle_cmac128_set_key nettle_cmac128_update nettle_cmac128_digest \
         nettle_cmac64_set_key nettle_cmac64_update nettle_cmac64_digest",
    ),
    row(
        Library::Nettle,
        "HKDF",
        Some(Function::Keyderive),
        "nettle_hkdf_extract nettle_hkdf_expand",
    ),
    row(
        Library::Nettle,
        "PBKDF2",
        Some(Function::Keyderive),
        "nettle_pbkdf2",
    ),
    row(
        Library::Nettle,
        "Balloon",
        Some(Function::Keyderive),
        "nettle_balloon",
    ),
    row(
        Library::Nettle,
        "RSA-PSS",
        Some(Function::Sign),
        "nettle_pss_encode_mgf1",
    ),
    row(
        Library::Nettle,
        "RSA-PSS",
        Some(Function::Verify),
        "nettle_pss_verify_mgf1",
    ),
    row(Library::Nettle, "RC2-128", None, "nettle_arctwo_gutmann128"),
];

/// What such a function stands for.
pub(super) fn function(name: &str) -> Option<&'static Row> {
    if !name.starts_with("CC") && !name.starts_with("nettle_") {
        return None;
    }
    FUNCTIONS.iter().find(|row| {
        row.names
            .split_ascii_whitespace()
            .any(|known| known == name)
    })
}

/// What a table of nettle stands for (`nettle-meta.h`), and what it does. A
/// table has the name that its functions begin with: `nettle_sha256` holds
/// `nettle_sha256_digest`.
pub(super) fn table(name: &str) -> Option<(&'static Row, Option<Function>)> {
    if !name.starts_with("nettle_") {
        return None;
    }
    let row = ["_digest", "_encrypt", "_set_key", "_set_encrypt_key"]
        .iter()
        .find_map(|end| functions::function(&format!("{name}{end}")))?;
    let function = row
        .function
        .filter(|function| matches!(function, Function::Digest | Function::Tag));
    Some((row, function))
}

/// Functions of nettle that do a part of the work for several algorithms. Its
/// headers give them to each of these (`#define sha384_update
/// nettle_sha512_update` in `sha2.h`), and SHAKE256 begins as SHA3-256 does.
/// Every one of the algorithms has a function of its own beside them, and
/// that one tells it.
const SHARED: &[&str] = &[
    "nettle_camellia256_crypt",
    "nettle_hmac_sha256_update",
    "nettle_hmac_sha512_update",
    "nettle_hmac_streebog512_update",
    "nettle_sha256_update",
    "nettle_sha3_256_init",
    "nettle_sha3_256_update",
    "nettle_sha512_update",
    "nettle_streebog512_update",
];

/// Whether a function says nothing of the algorithm, because several have it.
pub(super) fn is_shared(name: &str) -> bool {
    name.starts_with("nettle_") && SHARED.contains(&name)
}

/// Functions that take their algorithm as a value, or give a list from which
/// the program takes one, beside those of [`functions`].
const BY_VALUE: &[&str] = &[
    "CCCrypt",
    "CCCryptorCreate",
    "CCHmac",
    "nettle_get_aeads",
    "nettle_get_ciphers",
    "nettle_get_hashes",
    "nettle_get_macs",
    "nettle_lookup_hash",
];

/// Whether a function takes its algorithm as a value, so that the program
/// decides on it while it runs.
pub(super) fn by_value(name: &str) -> bool {
    BY_VALUE.contains(&name)
}

/// How the functions of OpenSSL and wolfSSL begin that are for one version of
/// the protocol only. The longer ones stand first.
const VERSIONS: &[(&str, bool, &str)] = &[
    ("DTLSv1_2", true, "1.2"),
    ("DTLSv1", true, "1.0"),
    ("TLSv1_3", false, "1.3"),
    ("TLSv1_2", false, "1.2"),
    ("TLSv1_1", false, "1.1"),
    ("TLSv1", false, "1.0"),
    ("SSLv3", false, "3.0"),
    ("SSLv2", false, "2.0"),
];

/// The version of TLS that a function is for, and whether it is DTLS, for a
/// function that is for one version. `SSLv23_method` and `TLS_method` leave
/// the version open.
pub(super) fn tls_version(name: &str) -> Option<(bool, &'static str)> {
    let name = name
        .strip_suffix("_method")
        .map(|name| name.strip_suffix("_client").unwrap_or(name))
        .map(|name| name.strip_suffix("_server").unwrap_or(name))?;
    let name = name.strip_prefix("wolf").unwrap_or(name);
    VERSIONS
        .iter()
        .find(|(start, _, _)| *start == name)
        .map(|(_, datagrams, version)| (*datagrams, *version))
}

// ---- texts with a version

/// A library that is built in, by a text with its version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct BuiltIn {
    /// The library
    pub library: &'static str,
    /// Its version
    pub version: String,
    /// The part of the library that says so (`MD5` in `MD5 part of OpenSSL`)
    pub part: Option<String>,
    /// The text
    pub text: String,
}

/// What the texts with a version in a piece of a program say, each with its
/// place.
#[derive(Debug, Default)]
pub(super) struct Versions {
    /// Those of a library that is in the program, or that the program was
    /// compiled for
    pub found: Vec<(usize, BuiltIn)>,
    /// Those at the end of a sentence that says neither of the two
    pub mentioned: Vec<(usize, BuiltIn)>,
    /// Whether the text is there that only OpenSSL itself has
    pub itself: bool,
}

fn regex(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern).unicode(false).build().ok()
}

/// The text that stands beside the version in the library of OpenSSL itself,
/// from 0.9.7 to the newest, and in LibreSSL: the function that gives the one
/// gives the other. A program that was only compiled for the library has the
/// version alone.
const ITSELF: &[u8] = b"OPENSSLDIR: ";
/// The same text in BoringSSL and in AWS-LC, which are not OpenSSL.
const OF_OTHERS: &[u8] = b"OPENSSLDIR: n/a";

/// Whether a library is one of those that [`ITSELF`] and the names of their
/// own functions tell of.
pub(super) fn is_openssl(library: &str) -> bool {
    matches!(library, OPENSSL | "SSLeay" | "LibreSSL")
}

/// Whether the version text of a library is also in programs that were only
/// compiled for it.
pub(super) fn is_in_headers(library: &str) -> bool {
    is_openssl(library) || matches!(library, "wolfSSL" | "libssh2")
}

/// Whether a library that says its version has the functions that stand under
/// another name in [`functions`]: SSLeay became OpenSSL, and
/// LibreSSL and AWS-LC keep the names of its functions.
pub(super) fn has_functions_of(library: &str, table: &str) -> bool {
    library == table
        || (table == OPENSSL && matches!(library, "SSLeay" | "LibreSSL" | "AWS-LC"))
        || (table == MBED_TLS && library == "PolarSSL")
}

/// How the texts start. Literal texts only, so that a large file is gone
/// through fast.
static STARTS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex(concat!(
        "(?:OpenSSL|SSLeay|LibreSSL|AWS-LC|AWS-LC FIPS|mbed TLS|Mbed TLS|PolarSSL|wolfSSL",
        "|Enabled GnuTLS|Libgcrypt|Libksba|GPGME|LibTomCrypt|Botan|Version: NSS) [0-9]",
        r"|SSH-2\.0-libssh2?[-_][0-9]|OPENSSLDIR: ",
    ))
});

/// What may stand in front of a version text, so that it counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InFront {
    /// Nothing: the library has the text for itself
    Nothing,
    /// Nothing, or "This is ", with which the library begins its text
    ThisIs,
    /// Words that say that the program was made with it: the header of the
    /// library gives the text to every program that is compiled for it
    Words,
}

/// The whole texts. A version alone is not enough: a program says "needs
/// OpenSSL 1.1.1 or later" without having it. OpenSSL writes its date behind
/// the version, or `xx XXX xxxx` in one that was not released; what a fork
/// adds to the version stands behind a plus sign (`1.1.1w+quic`). The others
/// count with what follows in the library itself, up to the end of the text
/// or of the line.
static TEXTS: LazyLock<Vec<(&'static str, Option<Regex>, InFront)>> = LazyLock::new(|| {
    const NUMBER: &str = r"([0-9]+\.[0-9]+(?:\.[0-9]+)*[a-z]{0,2})";
    const MORE: &str = "(?:-[A-Za-z0-9.+-]+)?";
    [
        (
            OPENSSL,
            format!(
                r"^OpenSSL {NUMBER}(?:[+-][A-Za-z0-9.+-]+)?(?: \[[a-z ]+\])? +(?:(?:FIPS )?[0-9]{{1,2}} [A-Z][a-z]{{2}} [0-9]{{4}}|xx XXX xxxx)"
            ),
            InFront::Words,
        ),
        (
            "SSLeay",
            format!(r"^SSLeay {NUMBER} [0-9]{{1,2}}-[A-Z][a-z]{{2}}-[0-9]{{4}}"),
            InFront::Words,
        ),
        (
            "LibreSSL",
            format!(r"^LibreSSL {NUMBER}\x00"),
            InFront::Nothing,
        ),
        (
            "AWS-LC",
            format!(r"^AWS-LC (?:FIPS )?{NUMBER}\x00"),
            InFront::Nothing,
        ),
        (
            "wolfSSL",
            format!(r"^wolfSSL {NUMBER}{MORE}\x00"),
            InFront::Nothing,
        ),
        (
            "GnuTLS",
            format!(
                r"^Enabled GnuTLS {NUMBER}(?:(?:pre|rc)[0-9]+|{MORE}) logging\.\.\.[\x00\r\n]"
            ),
            InFront::Nothing,
        ),
        (
            "libssh",
            format!(r"^SSH-2\.0-libssh[-_]{NUMBER}{MORE}[\x00\r\n]"),
            InFront::Nothing,
        ),
        (
            "libssh2",
            format!(r"^SSH-2\.0-libssh2_{NUMBER}(?:_DEV|{MORE})[\x00\r\n]"),
            InFront::Nothing,
        ),
        (
            MBED_TLS,
            format!(r"^[mM]bed TLS {NUMBER}\x00"),
            InFront::Nothing,
        ),
        (
            "PolarSSL",
            format!(r"^PolarSSL {NUMBER}\x00"),
            InFront::Nothing,
        ),
        (
            "Libgcrypt",
            format!(r"^Libgcrypt {NUMBER}{MORE} - The GNU Crypto Library[\x00\r\n]"),
            InFront::ThisIs,
        ),
        (
            "Libksba",
            format!(r"^Libksba {NUMBER}{MORE} - An X\.509 and CMS Library[\x00\r\n]"),
            InFront::ThisIs,
        ),
        (
            "GPGME",
            format!(r"^GPGME {NUMBER}{MORE} - The GnuPG Made Easy library[\x00\r\n]"),
            InFront::ThisIs,
        ),
        (
            "LibTomCrypt",
            format!(r"^LibTomCrypt {NUMBER} \("),
            InFront::Nothing,
        ),
        (
            "Botan",
            format!(r"^Botan {NUMBER} \([a-z]+, "),
            InFront::Nothing,
        ),
        (
            NSS,
            format!(
                r"^Version: NSS {NUMBER}(?: Basic ECC| Extended ECC)?(?: \(Customized build\))?(?: Beta)?(?: \(debug\))? ?\x00"
            ),
            InFront::Nothing,
        ),
    ]
    .into_iter()
    .map(|(library, pattern, in_front)| (library, regex(&pattern), in_front))
    .collect()
});

/// The longest text that is looked at behind the name of a library.
const LONGEST_TEXT: usize = 160;
/// How many bytes stand in both of two pieces of a file, so that each text
/// stands in one of them with all that is looked at around it.
pub(super) const IN_BOTH_PIECES: u64 = (IN_FRONT + LONGEST_TEXT + BEHIND) as u64;

/// The texts in a piece of a program that say which library is built in.
/// `first` and `last` say whether the data begin and end with the piece. At
/// most `left` texts are read, which is counted down.
pub(super) fn built_in(data: &[u8], first: bool, last: bool, left: &mut u64) -> Versions {
    let mut out = Versions::default();
    let Some(starts) = STARTS.as_ref() else {
        return out;
    };
    for seen in starts.find_iter(data) {
        let at = seen.start();
        let rest = data.get(at..).unwrap_or(&[]);
        if rest.starts_with(ITSELF) {
            // At the end of a piece it is read as a whole in the next one.
            let whole = last || rest.len() >= OF_OTHERS.len();
            out.itself |= whole && !rest.starts_with(OF_OTHERS);
            continue;
        }
        // On the border of two pieces it is read in the one that has the
        // words around it.
        if (!first && at < IN_FRONT) || (!last && rest.len() < LONGEST_TEXT + BEHIND) {
            continue;
        }
        let Some(fewer) = left.checked_sub(1) else {
            break;
        };
        *left = fewer;
        let rest = rest.get(..rest.len().min(LONGEST_TEXT)).unwrap_or(rest);
        let read = TEXTS.iter().find_map(|(library, pattern, in_front)| {
            let read = pattern.as_ref()?.captures(rest)?;
            Some((*library, read, *in_front))
        });
        let Some((library, read, in_front)) = read else {
            continue;
        };
        let text = |index: usize| {
            read.get(index)
                .map(|part| String::from_utf8_lossy(part.as_bytes()).into_owned())
        };
        let (Some(whole), Some(version)) = (text(0), text(1)) else {
            continue;
        };
        let end = at.saturating_add(whole.len());
        let mut around = Around::of(data, at, end);
        let part = part_in_front(&around.front).filter(|_| in_front == InFront::Words);
        let counts = match in_front {
            InFront::Nothing => around.is_alone(),
            InFront::ThisIs => {
                if let Some(front) = around.front.strip_suffix("This is ") {
                    around.front = front.to_string();
                }
                around.is_alone()
            }
            InFront::Words => part.is_some() || around.is_of_this_file(),
        };
        let whole = whole.trim_end_matches(['\0', '\n', '\r', ' ', '(']);
        let seen = BuiltIn {
            library,
            version,
            part: part.map(str::to_string),
            text: match part {
                Some(part) => format!("{part} part of {whole}"),
                None => whole.to_string(),
            },
        };
        if counts {
            out.found.push((at, seen));
        } else if in_front == InFront::Words && data.get(end) == Some(&0) {
            out.mentioned.push((at, seen));
        }
    }
    out
}

/// The parts of OpenSSL and SSLeay that name themselves in a text of their
/// own ("MD5 part of OpenSSL 1.0.2u  20 Dec 2019"), and the algorithm that a
/// part is, if it is one. The names stand in the sources of OpenSSL 0.9.6m
/// and 1.0.2u, in front of `OPENSSL_VERSION_PTEXT`. "SHA" is SHA-0 there, for
/// which this tool has no name.
const PARTS: &[(&str, Option<&str>)] = &[
    ("AES", Some("AES")),
    ("ASN.1", None),
    ("Big Number", None),
    ("BlowFish", Some("Blowfish")),
    ("Blowfish", Some("Blowfish")),
    ("CAMELLIA", Some("Camellia")),
    ("CAST", Some("CAST5")),
    ("CONF", None),
    ("CONF_def", None),
    ("Camellia", Some("Camellia")),
    ("DES", Some("DES")),
    ("DSA", Some("DSA")),
    ("DTLSv1", None),
    ("Diffie-Hellman", Some("DH")),
    ("EC", None),
    ("ECDH", Some("ECDH")),
    ("ECDSA", Some("ECDSA")),
    ("EVP", None),
    ("IDEA", Some("IDEA")),
    ("MD2", Some("MD2")),
    ("MD4", Some("MD4")),
    ("MD5", Some("MD5")),
    ("PEM", None),
    ("RAND", None),
    ("RC2", Some("RC2")),
    ("RC4", Some("RC4")),
    ("RC5", Some("RC5")),
    ("RIPE-MD160", Some("RIPEMD-160")),
    ("RSA", Some("RSA")),
    ("SEED", Some("SEED")),
    ("SHA", None),
    ("SHA-256", Some("SHA-256")),
    ("SHA-512", Some("SHA-512")),
    ("SHA1", Some("SHA-1")),
    ("SSLv2", None),
    ("SSLv2/3 compatibility", None),
    ("SSLv3", None),
    ("Stack", None),
    ("TLSv1", None),
    ("TXT_DB", None),
    ("X.509", None),
    ("lhash", None),
    ("libdes", Some("DES")),
];

/// The part of OpenSSL that names itself in front of the version. In a
/// sentence other words stand before it: "needs the MD5 part of OpenSSL".
fn part_in_front(front: &str) -> Option<&'static str> {
    let front = front.strip_suffix(" part of ")?;
    let (part, _) = PARTS
        .iter()
        .filter(|(part, _)| front.ends_with(part))
        .max_by_key(|(part, _)| part.len())?;
    is_bare(front.strip_suffix(part)?).then_some(*part)
}

/// The algorithm of a part of OpenSSL that its own text names; `None` for a
/// part that is no algorithm (`Stack part of OpenSSL`).
pub(super) fn part_of_openssl(part: &str) -> Option<&'static str> {
    PARTS
        .iter()
        .find(|(name, _)| *name == part)
        .and_then(|(_, algorithm)| *algorithm)
}

/// Up to which day a version of OpenSSL gets repairs from its project, as
/// `(first version, last day in seconds since 1970)`. A version that no row
/// holds is no longer supported when it is older than the newest one here,
/// and is not judged when it is newer. From the release strategy of the
/// OpenSSL project (openssl-library.org), read on 22 December 2026: "Version
/// 4.1 will be supported until 2027-11-23", "Version 4.0 will be supported
/// until 2027-05-14", "Version 3.5 will be supported until 2030-04-08 (LTS)",
/// and no other version is.
const OPENSSL_SUPPORTED: &[((u32, u32), i64)] = &[
    ((3, 5), 1_901_923_199),
    ((4, 0), 1_810_339_199),
    ((4, 1), 1_827_014_399),
];

/// Whether the project of OpenSSL still repairs a version, on a given day.
/// `None` when that is not known.
pub(super) fn openssl_supported(version: &str, now_unix: i64) -> Option<bool> {
    let mut numbers = version
        .split(|c: char| !c.is_ascii_digit())
        .map(|number| number.parse::<u32>().ok());
    let major = numbers.next()??;
    let minor = numbers.next().flatten();
    // The number of a file may have the first part only (`libcrypto.so.3`).
    let Some(minor) = minor else {
        return (major < 1).then_some(false);
    };
    let version = (major, minor);
    match OPENSSL_SUPPORTED
        .iter()
        .find(|(known, _)| *known == version)
    {
        Some((_, last)) => Some(now_unix <= *last),
        None => (version < (4, 1)).then_some(false),
    }
}

// ---- classes

/// The space of names that holds the cryptography of .NET.
const DOTNET_SPACE: &str = "System.Security.Cryptography";

/// The classes of .NET for one algorithm, beyond those that the reader of
/// source code has by their name alone ([`dotnet_tables::by_name`]).
const DOTNET: &[(&str, &str)] = &[
    ("AesCcm", "AES-CCM"),
    ("AesGcm", "AES-GCM"),
    ("ChaCha20Poly1305", "ChaCha20-Poly1305"),
    ("DSAManaged", "DSA"),
    ("ECDiffieHellman", "ECDH"),
    ("ECDiffieHellmanCng", "ECDH"),
    ("ECDiffieHellmanOpenSsl", "ECDH"),
    ("HKDF", "HKDF"),
    ("MLDsa", "ML-DSA"),
    ("MLDsaCng", "ML-DSA"),
    ("MLDsaOpenSsl", "ML-DSA"),
    ("MLKem", "ML-KEM"),
    ("MLKemCng", "ML-KEM"),
    ("MLKemOpenSsl", "ML-KEM"),
    ("PasswordDeriveBytes", "PBKDF1"),
    ("RSAManaged", "RSA"),
    ("Rfc2898DeriveBytes", "PBKDF2"),
    ("SlhDsa", "SLH-DSA"),
    ("SlhDsaCng", "SLH-DSA"),
    ("SlhDsaOpenSsl", "SLH-DSA"),
    ("X25519DiffieHellman", "X25519"),
    ("X25519DiffieHellmanCng", "X25519"),
    ("X25519DiffieHellmanOpenSsl", "X25519"),
];

/// What a class says by its name alone, by the space of names it is in.
pub(super) fn dotnet_class(space: &str, name: &str) -> Option<ByName> {
    if space == DOTNET_SPACE {
        return match name {
            // The hash is an argument.
            "SP800108HmacCounterKdf" => Some(ByName::Used("HMAC", Function::Keyderive)),
            // So are the two algorithms that work together.
            "CompositeMLDsa" | "CompositeMLDsaCng" => {
                Some(ByName::One("Composite ML-DSA, its parts not known"))
            }
            "CompositeMLKem" | "CompositeMLKemCng" => {
                Some(ByName::One("Composite ML-KEM, its parts not known"))
            }
            _ => dotnet_tables::by_name(name).or_else(|| {
                DOTNET
                    .iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, algorithm)| ByName::One(algorithm))
            }),
        };
    }
    if !space.contains("BouncyCastle") {
        return None;
    }
    classes::by_name(&format!("{space}.{name}").replace('.', "/"))
}

/// Classes of Tink that stand for one algorithm, from its source
/// (github.com/tink-crypto/tink-java, package `subtle`).
const TINK: &[(&str, &str)] = &[
    ("AesCtrJceCipher", "AES-CTR"),
    ("AesEaxJce", "AES-EAX"),
    ("AesGcmJce", "AES-GCM"),
    ("AesSiv", "AES-SIV"),
    ("ChaCha20", "ChaCha20"),
    ("ChaCha20Poly1305", "ChaCha20-Poly1305"),
    ("EcdsaSignJce", "ECDSA"),
    ("EcdsaVerifyJce", "ECDSA"),
    ("Ed25519Sign", "Ed25519"),
    ("Ed25519Verify", "Ed25519"),
    ("Hkdf", "HKDF"),
    ("PrfAesCmac", "AES-CMAC"),
    ("RsaSsaPkcs1SignJce", "RSASSA-PKCS1-v1_5"),
    ("RsaSsaPkcs1VerifyJce", "RSASSA-PKCS1-v1_5"),
    ("RsaSsaPssSignJce", "RSA-PSS"),
    ("RsaSsaPssVerifyJce", "RSA-PSS"),
    ("X25519", "X25519"),
    ("XChaCha20", "XChaCha20"),
    ("XChaCha20Poly1305", "XChaCha20-Poly1305"),
];

/// Classes of Conscrypt that stand for one algorithm, from its source
/// (github.com/google/conscrypt, `OpenSSLProvider.java`).
const CONSCRYPT: &[(&str, &str)] = &[
    ("DESEDESecretKeyFactory", "3DES"),
    ("OpenSSLAeadCipherAES$GCM", "AES-GCM"),
    ("OpenSSLAeadCipherAES$GCM$AES_128", "AES-128-GCM"),
    ("OpenSSLAeadCipherAES$GCM$AES_256", "AES-256-GCM"),
    ("OpenSSLAeadCipherChaCha20", "ChaCha20-Poly1305"),
    ("OpenSSLCipherChaCha20", "ChaCha20"),
    ("OpenSSLCipherRSA$PKCS1", "RSA"),
    ("OpenSSLECDHKeyAgreement", "ECDH"),
    ("OpenSSLEvpCipherAES$AES$CBC$NoPadding", "AES-CBC"),
    ("OpenSSLEvpCipherAES$AES$CBC$PKCS5Padding", "AES-CBC"),
    ("OpenSSLEvpCipherAES$AES$CTR", "AES-CTR"),
    ("OpenSSLEvpCipherAES$AES$ECB$NoPadding", "AES-ECB"),
    ("OpenSSLEvpCipherAES$AES$ECB$PKCS5Padding", "AES-ECB"),
    ("OpenSSLEvpCipherARC4", "RC4"),
    ("OpenSSLEvpCipherDESEDE$CBC$NoPadding", "3DES-CBC"),
    ("OpenSSLEvpCipherDESEDE$CBC$PKCS5Padding", "3DES-CBC"),
    ("OpenSSLMac$HmacMD5", "HMAC-MD5"),
    ("OpenSSLMac$HmacSHA1", "HMAC-SHA-1"),
    ("OpenSSLMac$HmacSHA224", "HMAC-SHA-224"),
    ("OpenSSLMac$HmacSHA256", "HMAC-SHA-256"),
    ("OpenSSLMac$HmacSHA384", "HMAC-SHA-384"),
    ("OpenSSLMac$HmacSHA512", "HMAC-SHA-512"),
    ("OpenSSLMessageDigestJDK$MD5", "MD5"),
    ("OpenSSLMessageDigestJDK$SHA1", "SHA-1"),
    ("OpenSSLMessageDigestJDK$SHA224", "SHA-224"),
    ("OpenSSLMessageDigestJDK$SHA256", "SHA-256"),
    ("OpenSSLMessageDigestJDK$SHA384", "SHA-384"),
    ("OpenSSLMessageDigestJDK$SHA512", "SHA-512"),
];

/// Whether a class of Java is one of Bouncy Castle. Programs for Android carry
/// it under a name of their own.
pub(super) fn is_bouncy_castle(name: &str) -> bool {
    name.contains("bouncycastle") || name.contains("spongycastle")
}

/// What a class of Java says by its name alone, by its whole name with `/`.
pub(super) fn java_class(name: &str) -> Option<ByName> {
    if is_bouncy_castle(name) {
        return classes::by_name(name);
    }
    let algorithm = match name {
        "javax/crypto/spec/DESKeySpec" => "DES",
        "javax/crypto/spec/DESedeKeySpec" => "3DES",
        "javax/crypto/spec/RC2ParameterSpec" => "RC2",
        "javax/crypto/spec/RC5ParameterSpec" => "RC5",
        "javax/crypto/spec/DHParameterSpec" => "DH",
        "java/security/spec/DSAParameterSpec" => "DSA",
        _ => {
            let (package, class) = name.rsplit_once('/')?;
            let table = match package {
                "com/google/crypto/tink/subtle" => TINK,
                "org/conscrypt" | "com/android/org/conscrypt" => CONSCRYPT,
                _ => return None,
            };
            let (_, algorithm) = table.iter().find(|(known, _)| *known == class)?;
            algorithm
        }
    };
    Some(ByName::One(algorithm))
}

/// What a call of Java says about its algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Call {
    /// The call stands for this algorithm
    Is(&'static str),
    /// The first argument names it
    Named,
    /// The first argument may name it, and nothing is said when it does not
    MayName,
}

/// The classes of Java whose `getInstance` takes the name of an algorithm.
const BY_NAME: &[(&str, Call)] = &[
    ("java/security/MessageDigest", Call::Named),
    ("java/security/Signature", Call::Named),
    ("java/security/KeyPairGenerator", Call::Named),
    ("java/security/KeyFactory", Call::Named),
    ("java/security/AlgorithmParameterGenerator", Call::Named),
    ("java/security/AlgorithmParameters", Call::MayName),
    ("javax/crypto/Cipher", Call::Named),
    ("javax/crypto/Mac", Call::Named),
    ("javax/crypto/KeyGenerator", Call::Named),
    ("javax/crypto/SecretKeyFactory", Call::Named),
    ("javax/crypto/KeyAgreement", Call::Named),
    ("javax/crypto/KEM", Call::Named),
    ("javax/crypto/KDF", Call::Named),
];

/// Functions of other packages of Java that stand for one algorithm.
const JAVA_FUNCTIONS: &[(&str, &[(&str, &str)])] = &[
    (
        "org/apache/commons/codec/digest/DigestUtils",
        &[
            ("md2", "MD2"),
            ("md2Hex", "MD2"),
            ("getMd2Digest", "MD2"),
            ("md5", "MD5"),
            ("md5Hex", "MD5"),
            ("getMd5Digest", "MD5"),
            ("sha", "SHA-1"),
            ("shaHex", "SHA-1"),
            ("getShaDigest", "SHA-1"),
            ("sha1", "SHA-1"),
            ("sha1Hex", "SHA-1"),
            ("getSha1Digest", "SHA-1"),
            ("sha256", "SHA-256"),
            ("sha256Hex", "SHA-256"),
            ("getSha256Digest", "SHA-256"),
            ("sha384", "SHA-384"),
            ("sha384Hex", "SHA-384"),
            ("sha512", "SHA-512"),
            ("sha512Hex", "SHA-512"),
        ],
    ),
    (
        "com/google/common/hash/Hashing",
        &[
            ("md5", "MD5"),
            ("sha1", "SHA-1"),
            ("sha256", "SHA-256"),
            ("sha384", "SHA-384"),
            ("sha512", "SHA-512"),
            ("hmacMd5", "HMAC-MD5"),
            ("hmacSha1", "HMAC-SHA-1"),
            ("hmacSha256", "HMAC-SHA-256"),
            ("hmacSha512", "HMAC-SHA-512"),
        ],
    ),
    (
        "org/springframework/util/DigestUtils",
        &[("md5Digest", "MD5"), ("md5DigestAsHex", "MD5")],
    ),
];

/// What a call says, by the class with `/` and the function; `None` for one
/// that has nothing to do with cryptography or is not known.
pub(super) fn java_call(class: &str, name: &str) -> Option<Call> {
    if name == "getInstance" {
        return BY_NAME
            .iter()
            .find(|(known, _)| *known == class)
            .map(|(_, call)| *call);
    }
    if name == "<init>" && class == "javax/crypto/spec/SecretKeySpec" {
        return Some(Call::MayName);
    }
    // The key store of Android: which hashes a key may be used with, and the
    // kind of a key in the older interface (developer.android.com/reference).
    if (class == "android/security/keystore/KeyGenParameterSpec$Builder" && name == "setDigests")
        || (class == "android/security/KeyPairGeneratorSpec$Builder" && name == "setKeyType")
    {
        return Some(Call::MayName);
    }
    JAVA_FUNCTIONS
        .iter()
        .find(|(known, _)| class.ends_with(known))
        .and_then(|(_, functions)| functions.iter().find(|(known, _)| *known == name))
        .map(|(_, algorithm)| Call::Is(algorithm))
}

/// Whether functions of a class may be known by their name.
pub(super) fn may_have_calls(class: &str) -> bool {
    BY_NAME.iter().any(|(known, _)| *known == class)
        || JAVA_FUNCTIONS
            .iter()
            .any(|(known, _)| class.ends_with(known))
        || class == "javax/crypto/spec/SecretKeySpec"
        || class.starts_with("android/security/")
}

/// Whether a text is a name that a function of Java for cryptography takes,
/// and that hardly stands for anything else ("Java Security Standard
/// Algorithm Names"). `DES`, `DH` and `EC` are words of their own as well.
pub(super) fn is_name_of_java(text: &str) -> bool {
    if text.len() < 3 || text.len() > 64 {
        return false;
    }
    if let Some((_, rest)) = text.split_once('/') {
        // `AES/CBC/PKCS5Padding`
        return rest.split_once('/').is_some_and(|(mode, padding)| {
            !mode.is_empty() && padding.to_ascii_lowercase().ends_with("padding")
        });
    }
    let small = text.to_ascii_lowercase();
    ["withrsa", "withdsa", "withecdsa"]
        .iter()
        .any(|part| small.contains(part))
        || ["hmac", "pbkdf2with", "pbewith"]
            .iter()
            .any(|start| small.starts_with(start) && small.len() > start.len())
        || matches!(
            text,
            "MD2"
                | "MD4"
                | "MD5"
                | "SHA1"
                | "SHA-1"
                | "SHA-224"
                | "SHA-256"
                | "SHA-384"
                | "SHA-512"
                | "AES"
                | "DESede"
                | "TripleDES"
                | "ARCFOUR"
                | "RC2"
                | "RC4"
                | "Blowfish"
                | "RSA"
                | "DSA"
        )
}

static JAVA_WORDS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    regex(
        "java/security/|javax/crypto/|castle/crypto/|castle/pqc/|DigestUtils|common/hash/Hashing|\
         /conscrypt/|crypto/tink/subtle/|android/security/",
    )
});

/// Whether a class file has a name in it that this tool looks for: most
/// classes have none.
pub(super) fn may_name_cryptography(data: &[u8]) -> bool {
    JAVA_WORDS
        .as_ref()
        .is_some_and(|words| words.is_match(data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::names;
    use crate::model::Family;

    #[test]
    fn a_library_is_known_by_the_whole_name_of_its_file() {
        for (file, library_of, number) in [
            ("libcrypto.so.0.9.8", OPENSSL, Some("0.9.8")),
            ("libcrypto.so.10", OPENSSL, Some("10")),
            ("libssl.so.3", OPENSSL, Some("3")),
            ("libeay32.dll", OPENSSL, None),
            ("LIBEAY32.dll", OPENSSL, None),
            ("libcrypto-1_1-x64.dll", OPENSSL, Some("1.1")),
            ("cygcrypto-1.0.0.dll", OPENSSL, Some("1.0.0")),
            ("/usr/lib/libcrypto.0.9.8.dylib", OPENSSL, Some("0.9.8")),
            (
                "/usr/lib/libcrypto.46.dylib",
                "OpenSSL or LibreSSL",
                Some("46"),
            ),
            ("libcrypto.so", OPENSSL, None),
            ("libssl3.so", NSS, None),
            ("ssl3.dll", NSS, None),
            ("libbotan-2.so.19", "Botan", Some("2.")),
            ("libcrypt.so.1", "crypt, for passwords", Some("1")),
            ("libgcrypt.so.11", "Libgcrypt", Some("11")),
            ("libksba.so.8", "Libksba", Some("8")),
            ("libgnutls.so.30", "GnuTLS", Some("30")),
            ("libgnutlsxx.so.30", "GnuTLS", Some("30")),
            ("libgnutlsxx-30.dll", "GnuTLS", Some("30")),
            ("libgnutls-30.dll", "GnuTLS", Some("30")),
            ("/opt/lib/libgnutls-dane.0.dylib", "GnuTLS", Some("0")),
            ("bcrypt.dll", "Windows CNG", None),
            (
                "/System/Library/Frameworks/Security.framework/Versions/A/Security",
                "Apple Security framework",
                None,
            ),
        ] {
            let read = library(file).unwrap_or_else(|| panic!("{file}"));
            assert_eq!(read.library, library_of, "{file}");
            let number = number.map(|number| number.trim_end_matches('.').to_string());
            assert_eq!(read.number, number, "{file}");
        }
        for file in [
            "libc.so.6",
            "libcryptography.so",
            "libcryptoki.so",
            "libsslcommon.so.1",
            "libcrypto-engine.so",
            "bcrypt.so",
            "libgnutls-openssl.so.27",
            "libgnutlsyy.so.30",
            "libsodiumxx.so.1",
            "kernel32.dll",
            "",
            ".",
        ] {
            assert_eq!(library(file), None, "{file}");
        }
    }

    #[test]
    fn the_number_of_a_file_is_a_version_only_where_the_project_numbers_it_so() {
        for (file, version, number) in [
            ("libcrypto.so.0.9.8", Some("0.9.8"), None),
            ("libcrypto.so.1.0.0", Some("1.0"), None),
            ("libcrypto.so.1.0.2", Some("1.0.2"), None),
            ("libcrypto.so.1.1", Some("1.1"), None),
            ("libssl.so.3", Some("3"), None),
            ("libcrypto-1_1-x64.dll", Some("1.1"), None),
            // Given by a distributor, and by LibreSSL.
            ("libcrypto.so.10", None, Some("10")),
            ("libcrypto.so.50.2.0", None, Some("50.2.0")),
            ("libgnutls.so.30", None, Some("30")),
            ("libgcrypt.so.20", None, Some("20")),
            ("libssh2.so.1.0.1", None, Some("1.0.1")),
            ("libnettle.so.8", None, Some("8")),
            ("libhogweed.so.6", None, Some("6")),
            ("libbotan-1.10.so.1", Some("1.10"), None),
            ("libbotan-2.so.19", Some("2"), None),
            ("libbotan-3.6.6.1.dylib", Some("3"), None),
            ("libmbedcrypto.so.16", None, Some("16")),
            ("libmbedcrypto.so.3.6.2", Some("3.6.2"), None),
            ("libpolarssl.so.1.3.9", Some("1.3.9"), None),
            ("liboqs.so.5", None, Some("5")),
            ("liboqs.so.0.10.0", Some("0.10.0"), None),
            ("libcrypto.so", None, None),
            ("libnss3.so", None, None),
        ] {
            let read = library(file).unwrap_or_else(|| panic!("{file}"));
            assert_eq!(read.version().as_deref(), version, "{file}");
            assert_eq!(read.file_number().as_deref(), number, "{file}");
        }
    }

    #[test]
    fn a_name_speaks_of_cryptography_by_whole_words() {
        for file in [
            "libaws-lc.so.1",
            "libaws_lc.dylib",
            "libbearssl.so.0",
            "libs2n.so.1",
            "libs2n.1.dylib",
            "LIBS2N.DLL",
            "librustls.so.0",
            "@rpath/librustls.dylib",
            "libksba-extra.so.8",
            "libsodiumxx.so.1",
            "libnettle-extra.so.1",
            "nettle-8.dll",
            "C:\\app\\wolfSSL.dll",
            "jna.sodium.dll",
            "libcurl-gnutls.so.4",
            "libssl-fips.so.1",
            "libtls.so.28",
            "libgnutls-openssl.so.27",
            "libressl.so",
            "libargon2-extra.so.1",
            "libblake3.so.0",
            "libsecp256k1.so.2",
        ] {
            let read = by_its_name(file).unwrap_or_else(|| panic!("{file}"));
            assert_eq!(read.library, NOT_KNOWN, "{file}");
            assert_eq!(read.number, None, "{file}");
            assert_eq!(library(file), None, "{file}");
        }
        for file in [
            "libtrustls.so.1",
            "libs2nd.so.1",
            "libs2.so.1",
            "libs2namespaces.so",
            "libksbar.so.1",
            "libnettles.so.1",
            "libsodiumlamp.so",
            "libawslcd.so.1",
            "libaws-lcd.so.1",
            "libaws-c-common.so.1",
            "liblc-aws.so",
            "libargon.so.2",
            "libblake.so.1",
            "libtitles.so.3",
            "libxx.so.1",
            "libpp.so",
            "lib.so",
            "libc.so.6",
            "libapp.so",
            "kernel32.dll",
            "",
            ".",
        ] {
            assert_eq!(by_its_name(file), None, "{file}");
        }
    }

    #[test]
    fn a_version_text_counts_only_where_the_library_itself_writes_it() {
        let read = |text: &str| -> Vec<(String, Option<String>)> {
            built_in(text.as_bytes(), true, true, &mut 100)
                .found
                .into_iter()
                .map(|(_, seen)| (format!("{} {}", seen.library, seen.version), seen.part))
                .collect()
        };
        for (text, library, part) in [
            ("\0OpenSSL 1.0.1e 11 Feb 2013\0", "OpenSSL 1.0.1e", None),
            (
                "\0OpenSSL 1.0.1e-fips 11 Feb 2013\0",
                "OpenSSL 1.0.1e",
                None,
            ),
            (
                "\0OpenSSL 0.9.8e-fips-rhel5 01 Jul 2008\0",
                "OpenSSL 0.9.8e",
                None,
            ),
            (
                "\0OpenSSL 0.9.6b [engine] 9 Jul 2001\0",
                "OpenSSL 0.9.6b",
                None,
            ),
            (
                "\0OpenSSL 1.1.1k  FIPS 25 Mar 2021\0",
                "OpenSSL 1.1.1k",
                None,
            ),
            (
                "\0MD5 part of OpenSSL 1.0.1e 11 Feb 2013\0",
                "OpenSSL 1.0.1e",
                Some("MD5"),
            ),
            (
                "x\0RC4 part of SSLeay 0.9.0b 29-Jun-1998\0",
                "SSLeay 0.9.0b",
                Some("RC4"),
            ),
            // The last byte of a table in front, and the longest name counts.
            (
                "zBlowfish part of OpenSSL 1.0.2u  20 Dec 2019\0",
                "OpenSSL 1.0.2u",
                Some("Blowfish"),
            ),
            (
                "\0DTLSv1 part of OpenSSL 1.0.2u  20 Dec 2019\0",
                "OpenSSL 1.0.2u",
                Some("DTLSv1"),
            ),
            (
                "\0built with OpenSSL 1.1.1w  11 Sep 2023\n\0",
                "OpenSSL 1.1.1w",
                None,
            ),
            (
                "\0\n\nThis is Libgcrypt 1.8.1 - The GNU Crypto Library\nCopyright (C)\0",
                "Libgcrypt 1.8.1",
                None,
            ),
            (
                "\0Libgcrypt 1.10.0 - The GNU Crypto Library\0",
                "Libgcrypt 1.10.0",
                None,
            ),
            (
                "\0Version: NSS 3.12.4.5 Basic ECC (Customized build) Beta (debug)\0",
                "NSS 3.12.4.5",
                None,
            ),
            // A fork with a name of its own, and a version not yet released
            (
                "\0OpenSSL 1.1.1w+quic  11 Sep 2023\0",
                "OpenSSL 1.1.1w",
                None,
            ),
            ("\0OpenSSL 3.6.0-dev xx XXX xxxx\0", "OpenSSL 3.6.0", None),
            ("\0AWS-LC 1.42.0\0", "AWS-LC 1.42.0", None),
            ("\0AWS-LC FIPS 3.1.0\0", "AWS-LC 3.1.0", None),
            ("\0wolfSSL 5.8.2\0", "wolfSSL 5.8.2", None),
            (
                "\0Enabled GnuTLS 3.8.14 logging...\n\0",
                "GnuTLS 3.8.14",
                None,
            ),
            (
                "\0Enabled GnuTLS 3.7.0pre0 logging...\n\0",
                "GnuTLS 3.7.0",
                None,
            ),
            (
                "\0\n\nThis is Libksba 1.6.7 - An X.509 and CMS Library\nCopyright\0",
                "Libksba 1.6.7",
                None,
            ),
            (
                "\0\n\nThis is GPGME 2.0.1 - The GnuPG Made Easy library\nCopyright\0",
                "GPGME 2.0.1",
                None,
            ),
            (
                "\0\n\nThis is Libgcrypt 1.12.2-unknown - The GNU Crypto Library\n\0",
                "Libgcrypt 1.12.2",
                None,
            ),
            ("\0SSH-2.0-libssh_0.12.2\0", "libssh 0.12.2", None),
            ("\0SSH-2.0-libssh-0.5.4\0", "libssh 0.5.4", None),
            ("\0SSH-2.0-libssh2_1.11.1\0", "libssh2 1.11.1", None),
            ("\0SSH-2.0-libssh2_1.11.2_DEV\r\n\0", "libssh2 1.11.2", None),
            ("\0LibreSSL 3.8.2\0", "LibreSSL 3.8.2", None),
            ("\0mbed TLS 2.28.0\0", "Mbed TLS 2.28.0", None),
            (
                "\0LibTomCrypt 1.18.2 (www.libtom.net)\0",
                "LibTomCrypt 1.18.2",
                None,
            ),
            ("\0Version: NSS 3.135 \0", "NSS 3.135", None),
        ] {
            assert_eq!(
                read(text),
                [(library.to_string(), part.map(str::to_string))],
                "{text}"
            );
        }
        for text in [
            "\0this program needs OpenSSL 1.1.1 or later\0",
            "\0This app requires OpenSSL 1.0.2k 26 Jan 2017 or newer\0",
            "\0tested against OpenSSL 1.1.1w 11 Sep 2023\0",
            "\0needs SSLeay 0.9.0b 29-Jun-1998 or later\0",
            "\0needs the MD5 part of OpenSSL 1.0.1e 11 Feb 2013\0",
            "\0This is part of OpenSSL 1.0.1e 11 Feb 2013\0",
            "\0This app requires Libgcrypt 1.8.1 - The GNU Crypto Library\0",
            "\0This app requires:\nLibgcrypt 1.8.1 - The GNU Crypto Library\0",
            "\0Libgcrypt 1.8.1 - The GNU Crypto Library or newer\0",
            "\0wants $Header: x $ Version: NSS 3.12.4 or later\0",
            "\0Version: NSS 3.12.4 or later\0",
            "\0needs\nVersion: NSS 3.12.4\0",
            "\0needs:\nmbed TLS 2.28.0\0",
            "\0GnuTLS 3.8.14\0",
            "\0Enabled GnuTLS %s logging...\n\0",
            "\0Not Enabled GnuTLS 3.8.14 logging...\n\0",
            "\0This app requires Libksba 1.6.7 - An X.509 and CMS Library\0",
            "\0not This is GPGME 2.0.1 - The GnuPG Made Easy library\0",
            "\0wolfSSL 5.8.2 or newer\0",
            "\0wolfSSL Entering\0",
            "\0refused SSH-2.0-libssh_0.9.6\0",
            "\0SSH-2.0-libssh_0.9.6 and older\0",
            "\0SSH-2.0-libssh*\0",
            "\0SSH-2.0-OpenSSH_9.9\0",
            // Cut off half way
            "\0Enabled GnuTLS 3.8.14 log",
            "\0This is Libksba 1.6.7 - An X.509 and",
            "\0SSH-2.0-libssh2_1.11",
            "\0OpenSSL 1.0.2k 26 Jan 20",
            "\0Libgcrypt 1.8.1 - The GNU Crypto Lib",
            "\0Version: NSS 3.12.4",
            "\0OpenSSL 1.1.1\0",
            "\0built with LibreSSL 3.8.2\0",
            "\0LibreSSL 3.8.2 or newer\0",
            "\0OpenSSL version\0",
            "OpenSSL 1.",
            "",
        ] {
            assert_eq!(read(text), [], "{text}");
        }
    }

    #[test]
    fn every_algorithm_named_here_is_one_that_this_tool_reads() {
        let classes = DOTNET
            .iter()
            .map(|(_, algorithm)| *algorithm)
            // One that this tool has no judgement on.
            .chain(FUNCTIONS.iter().map(|row| row.algorithm))
            .filter(|algorithm| *algorithm != "Balloon");
        let functions = JAVA_FUNCTIONS
            .iter()
            .flat_map(|(_, functions)| functions.iter().map(|(_, algorithm)| *algorithm));
        let parts = PARTS.iter().filter_map(|(part, _)| part_of_openssl(part));
        assert_eq!(parts.clone().count(), 25);
        for algorithm in classes.chain(functions).chain(parts) {
            let spec = names::parse(algorithm);
            assert!(
                spec.as_ref()
                    .is_some_and(|spec| spec.family != Family::Unknown),
                "{algorithm}: {spec:?}"
            );
        }
        assert_eq!(part_of_openssl("Stack"), None);
    }

    #[test]
    fn a_class_is_known_by_its_whole_name() {
        assert_eq!(
            dotnet_class(DOTNET_SPACE, "MD5CryptoServiceProvider"),
            Some(ByName::One("MD5"))
        );
        for class in [
            "MD5CryptoServiceProvider",
            "MACTripleDES",
            "RijndaelManaged",
            "RSAPKCS1SignatureFormatter",
            "SP800108HmacCounterKdf",
            "CompositeMLDsa",
        ] {
            assert!(dotnet_class(DOTNET_SPACE, class).is_some(), "{class}");
            for space in ["My.Own", "", "System.Security.Cryptography.Xml"] {
                assert_eq!(dotnet_class(space, class), None, "{space}.{class}");
            }
        }
        assert_eq!(
            dotnet_class("Org.BouncyCastle.Crypto.Engines", "DesEdeEngine"),
            Some(ByName::Cipher("3DES"))
        );
        assert_eq!(
            java_class("org/bouncycastle/crypto/digests/MD5Digest"),
            Some(ByName::One("MD5"))
        );
        assert_eq!(
            java_class("shaded/org/bouncycastle/crypto/engines/RC4Engine"),
            Some(ByName::One("RC4"))
        );
        // The size of SHAKE is an argument, in C# as in Java.
        for class in [
            dotnet_class("Org.BouncyCastle.Crypto.Digests", "ShakeDigest"),
            java_class("org/spongycastle/crypto/digests/SHAKEDigest"),
        ] {
            assert_eq!(class, Some(ByName::One("SHAKE")));
        }
        assert_eq!(
            dotnet_class("Org.BouncyCastle.Crypto.Modes", "GcmBlockCipher"),
            Some(ByName::Around("GCM"))
        );
        assert_eq!(
            java_class("org/bouncycastle/pqc/crypto/mlkem/MLKEMGenerator"),
            Some(ByName::One("ML-KEM"))
        );
        assert_eq!(java_class("org/bouncycastle/crypto/engines/Engine"), None);
        assert_eq!(java_class("java/lang/String"), None);
        assert_eq!(
            java_call("java/security/MessageDigest", "getInstance"),
            Some(Call::Named)
        );
        assert_eq!(java_call("java/util/Calendar", "getInstance"), None);
        assert_eq!(
            java_call("org/apache/commons/codec/digest/DigestUtils", "md5Hex"),
            Some(Call::Is("MD5"))
        );
    }

    #[test]
    fn the_support_of_openssl_ends_on_a_day() {
        // 22 December 2026.
        let now = 1_797_897_600;
        for (version, supported) in [
            ("0.9.8", Some(false)),
            ("1.0.1e", Some(false)),
            ("1.1.1k", Some(false)),
            ("1.1", Some(false)),
            ("3.0.13", Some(false)),
            ("3.5.4", Some(true)),
            ("3.6.0", Some(false)),
            ("4.0.1", Some(true)),
            ("4.1.0", Some(true)),
            // Newer than this table, or without the part that decides.
            ("4.2.0", None),
            ("5.0", None),
            ("3", None),
            ("1", None),
            ("10", None),
            ("", None),
        ] {
            assert_eq!(openssl_supported(version, now), supported, "{version}");
        }
        assert_eq!(openssl_supported("4.0.1", 1_820_000_000), Some(false));
        assert_eq!(openssl_supported("3.5.4", 1_901_923_199), Some(true));
        assert_eq!(openssl_supported("3.5.4", 1_901_923_200), Some(false));
    }
}
