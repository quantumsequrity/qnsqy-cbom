//! Damaged input: every reader and the archive code must take any bytes
//! without failing.
//!
//! The scan catches a failing reader and goes on, but a failure is still a
//! defect: the file is then not read at all. This test takes one small
//! valid example of every format, damages it in many ways (bits flipped,
//! bytes set to boundary values, parts cut off, parts repeated, lengths
//! set to huge numbers) and hands each damaged copy to all readers. The
//! damage is drawn from a fixed sequence, so a failure can be repeated.

use crate::archive::{self, testing as arch, Budget};
use crate::fsio::FileView;
use crate::limits::Limits;
use crate::readers::{self, Ctx};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// A small generator of numbers that gives the same sequence every run
/// (xorshift64*).
pub(crate) struct Sequence(pub(crate) u64);

impl Sequence {
    pub(crate) fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub(crate) fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
}

/// One damaged copy of an example.
pub(crate) fn damage(example: &[u8], seq: &mut Sequence) -> Vec<u8> {
    let mut out = example.to_vec();
    for _ in 0..1 + seq.below(4) {
        let len = out.len();
        match seq.below(8) {
            // One bit flipped.
            0 if len > 0 => {
                let at = seq.below(len);
                out[at] ^= 1 << seq.below(8);
            }
            // One byte set to a boundary value.
            1 if len > 0 => {
                let at = seq.below(len);
                out[at] = [0x00, 0xFF, 0x7F, 0x80, 0x30, 0x0A][seq.below(6)];
            }
            // Cut off.
            2 => out.truncate(seq.below(len + 1)),
            // Bytes put in.
            3 => {
                let at = seq.below(len + 1);
                let extra: Vec<u8> = (0..1 + seq.below(16)).map(|_| seq.next() as u8).collect();
                out.splice(at..at, extra);
            }
            // A part repeated.
            4 if len > 1 => {
                let from = seq.below(len);
                let to = from + seq.below(len - from);
                let part = out[from..to].to_vec();
                let at = seq.below(len + 1);
                out.splice(at..at, part);
            }
            // Four bytes set to a huge number, as a length would be.
            5 if len >= 4 => {
                let at = seq.below(len - 3);
                let value: [u8; 4] = [
                    [0xFF, 0xFF, 0xFF, 0xFF],
                    [0x7F, 0xFF, 0xFF, 0xFF],
                    [0xFF, 0xFF, 0xFF, 0x7F],
                    [0x00, 0x00, 0x00, 0x80],
                ][seq.below(4)];
                out[at..at + 4].copy_from_slice(&value);
            }
            // A part removed.
            6 if len > 1 => {
                let from = seq.below(len);
                let to = from + seq.below(len - from);
                out.drain(from..to);
            }
            // A part filled with one byte.
            _ if len > 0 => {
                let from = seq.below(len);
                let to = from + seq.below((len - from).min(64));
                let byte = seq.next() as u8;
                out[from..to].fill(byte);
            }
            _ => {}
        }
    }
    out
}

pub(crate) fn pem(label: &str, body: &[u8]) -> Vec<u8> {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(body)
    )
    .into_bytes()
}

/// A DER structure of nested sequences, integers and strings: not a key,
/// but the shape of one.
fn der_like() -> Vec<u8> {
    let integer = |n: usize| {
        let mut out = vec![0x02, 0x81, n as u8];
        out.extend(std::iter::repeat_n(0x5A, n));
        out
    };
    let mut inner = vec![0x02, 0x01, 0x00];
    inner.extend(integer(129));
    inner.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
    inner.extend(integer(128));
    let mut out = vec![0x30, 0x82, (inner.len() >> 8) as u8, inner.len() as u8];
    out.extend(inner);
    out
}

fn ssh_public_line() -> Vec<u8> {
    let mut blob = Vec::new();
    for part in [&b"ssh-ed25519"[..], &[0x41u8; 32]] {
        blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
        blob.extend_from_slice(part);
    }
    format!("ssh-ed25519 {} user@host\n", STANDARD.encode(blob)).into_bytes()
}

fn keytab() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&1u16.to_be_bytes());
    for part in [&b"EXAMPLE.TEST"[..], b"host"] {
        body.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
        body.extend_from_slice(part);
    }
    body.extend_from_slice(&[0, 0, 0, 1, 0x65, 0, 0, 0, 3]);
    body.extend_from_slice(&18u16.to_be_bytes());
    body.extend_from_slice(&32u16.to_be_bytes());
    body.extend_from_slice(&[0x42; 32]);
    let mut out = vec![5u8, 2];
    out.extend_from_slice(&i32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn kdbx() -> Vec<u8> {
    let mut out = vec![
        0x03, 0xD9, 0xA2, 0x9A, 0x67, 0xFB, 0x4B, 0xB5, 0x01, 0x00, 0x04, 0x00,
    ];
    let field = |id: u8, data: &[u8]| {
        let mut f = vec![id];
        f.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        f.extend_from_slice(data);
        f
    };
    out.extend(field(
        2,
        &[
            0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC,
            0x5A, 0xFF,
        ],
    ));
    let mut kdf = vec![0x00, 0x01, 0x42, 5, 0, 0, 0];
    kdf.extend_from_slice(b"$UUID");
    kdf.extend_from_slice(&[16, 0, 0, 0]);
    kdf.extend_from_slice(&[
        0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1,
        0xE6,
    ]);
    kdf.extend_from_slice(&[
        0x05, 1, 0, 0, 0, b'I', 8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    out.extend(field(11, &kdf));
    out.extend(field(0, b"\r\n\r\n"));
    out
}

fn luks1() -> Vec<u8> {
    let mut h = vec![0u8; 592];
    h[..6].copy_from_slice(b"LUKS\xBA\xBE");
    h[7] = 1;
    h[8..11].copy_from_slice(b"aes");
    h[40..51].copy_from_slice(b"xts-plain64");
    h[72..78].copy_from_slice(b"sha256");
    h[111] = 64;
    h[208..212].copy_from_slice(&0x00AC_71F3u32.to_be_bytes());
    h[214] = 0x10;
    h
}

fn luks2() -> Vec<u8> {
    let meta = br#"{"keyslots":{"0":{"type":"luks2","key_size":64,"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1000}}},"segments":{"0":{"type":"crypt","encryption":"aes-xts-plain64"}}}"#;
    let mut h = vec![0u8; 8192];
    h[..6].copy_from_slice(b"LUKS\xBA\xBE");
    h[7] = 2;
    h[8..16].copy_from_slice(&8192u64.to_be_bytes());
    h[4096..4096 + meta.len()].copy_from_slice(meta);
    h
}

fn encrypted_zip() -> Vec<u8> {
    // One stored entry, then its directory entry marked as encrypted with
    // the WinZip AES extra field.
    let mut file = arch::zip_stored(&[("secret.txt", b"filler filler filler")]);
    if let Some(at) = file.windows(4).position(|w| w == b"PK\x01\x02") {
        file[at + 8] = 1;
        file[at + 10] = 99;
    }
    file
}

/// One small valid example of every format the tool reads.
/// The `SubjectPublicKeyInfo` of an RSA key made of filler bytes.
fn rsa_public_key() -> Vec<u8> {
    let mut n: Vec<u8> = (0..256usize).map(|i| (i * 167 + 13) as u8).collect();
    n[0] = 0xC3;
    n[255] = 0x01;
    readers::keys::rsa_from_magnitudes(&n, &[1, 0, 1])
        .and_then(|facts| facts.spki)
        .unwrap_or_default()
}

/// A GnuPG keybox with one OpenPGP public key packet made of filler.
fn keybox() -> Vec<u8> {
    let mut key = vec![4u8, 0x65, 0, 0, 0, 1, 0x08, 0x00];
    key.extend([0xC3u8; 256]);
    key.extend([0x00, 0x11, 0x01, 0x00, 0x01]);
    let length = key.len() - 192;
    let mut packet = vec![0xC6, (length >> 8) as u8 + 192, (length & 0xFF) as u8];
    packet.extend(key);
    let mut out = vec![0, 0, 0, 32, 1, 1, 0, 2];
    out.extend(b"KBXf");
    out.resize(32, 0);
    let start = 40usize;
    let total = start + packet.len() + 20;
    let mut blob = (total as u32).to_be_bytes().to_vec();
    blob.extend([2, 1, 0, 0]);
    blob.extend((start as u32).to_be_bytes());
    blob.extend((packet.len() as u32).to_be_bytes());
    blob.resize(start, 0);
    blob.extend(packet);
    blob.resize(total, 0);
    out.extend(blob);
    out
}

/// A variable of the firmware as Linux shows it: four bytes of attributes,
/// then a signature list with one RSA-2048 key made of filler.
fn uefi_variable() -> Vec<u8> {
    let mut out = vec![0x27, 0, 0, 0];
    out.extend([
        0xe8, 0x66, 0x57, 0x3c, 0x9c, 0x26, 0x34, 0x4e, 0xaa, 0x14, 0xed, 0x77, 0x6e, 0x85, 0xb3,
        0xb6,
    ]);
    out.extend((28u32 + 16 + 256).to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend((16u32 + 256).to_le_bytes());
    out.extend([0x77u8; 16]);
    let mut n = vec![0xC3u8; 256];
    n[255] = 0x01;
    out.extend(n);
    out
}

/// A private key file of gpg-agent around filler: no key.
fn gnupg_key() -> Vec<u8> {
    format!(
        "Created: 20260102T030405\nKey: (protected-private-key\n (rsa\n  (n #00{}#)\n  (e #010001#)\n  (protected \
         openpgp-s2k3-ocb-aes\n   ((sha1 #0102030405060708# \"65536\") #000102030405060708090A0B#)\n   \
         #A1A2A3A4A5A6A7A8#)\n )\n)\n",
        crate::parse::hex(&[0xC3u8; 256])
    )
    .into_bytes()
}

/// A binary file with a public key inside, which the deep scan finds.
fn binary_with_key() -> Vec<u8> {
    let mut out: Vec<u8> = (0..400usize).map(|i| (i * 31 + 7) as u8 | 0x80).collect();
    out.extend(rsa_public_key());
    out.extend((0..200usize).map(|i| (i * 13 + 5) as u8 | 0x80));
    out
}

/// A tar archive in the format without a mark.
fn old_tar() -> Vec<u8> {
    let mut file = arch::tar(&[("etc/id.pub", &ssh_public_line())]);
    file[257..265].fill(0);
    file[148..156].fill(b' ');
    let sum: u32 = file[..512].iter().map(|b| u32::from(*b)).sum();
    file[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    file
}

/// A signed update of a variable of the firmware.
fn signed_update() -> Vec<u8> {
    use crate::parse::derw;
    let algorithm = |oid: &str| derw::sequence(&[&derw::oid(oid).unwrap(), &[0x05, 0x00]]);
    let digest = algorithm("2.16.840.1.101.3.4.2.1");
    let signature = derw::sequence(&[
        &[0x02, 0x01, 0x01],
        &derw::element(0x31, &digest),
        &derw::sequence(&[&derw::oid("1.2.840.113549.1.7.1").unwrap()]),
        &derw::element(
            0x31,
            &derw::sequence(&[
                &[0x02, 0x01, 0x01],
                &derw::sequence(&[&derw::sequence(&[]), &[0x02, 0x01, 0x07]]),
                &digest,
                &algorithm("1.2.840.113549.1.1.1"),
                &derw::element(0x04, &[0x42; 64]),
            ]),
        ),
    ]);
    let mut file = vec![0u8; 16];
    file.extend(u32::try_from(24 + signature.len()).unwrap().to_le_bytes());
    file.extend([
        0x00, 0x02, 0xf1, 0x0e, 0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49, 0x8a, 0xa9, 0x34,
        0x7d, 0x37, 0x56, 0x65, 0xa7,
    ]);
    file.extend(signature);
    file.extend_from_slice(&uefi_variable()[4..]);
    file
}

/// Programs with the settings of TLS and SSH, the rounds of passwords, and the
/// libraries that take an algorithm by a name of their own.
fn code_of_libraries() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("lib.c", "#include <botan/hash.h>\n#include <cryptopp/modes.h>\n#define PICK \"MD5\"\nstatic const char NAME[] = \"SHA1\";\n#if 0\nMD5_Init(c);\n#endif\nvoid f(const EVP_MD *md) {\n EVP_get_digestbyname(PICK);\n EVP_get_digestbyname(NAME);\n EVP_Q_mac(0, \"HMAC\", 0, md, 0, k, 1, d, 1, o, 1, 0);\n HMAC(md, k, 1, d, 1, o, 0);\n SHA256 h;\n RSASS<PSS, CryptoPP::SHA256>::Signer q(k);\n SSL_CTX_set_min_proto_version(c, TLS1_VERSION);\n ssh_options_set(s, SSH_OPTIONS_CIPHERS_C_S, \"+aes128-cbc,none\");\n PKCS5_PBKDF2_HMAC(p, 1, s, 8, 1 << 12, EVP_sha1(), 20, k);\n t = crypto_alloc_aead(\"authenc(hmac(sha1),cbc(aes))\", 0, 0);\n sa.salg_name = \"cbc(aes)\";\n EVP_PKEY_Q_keygen(0, 0, \"RSA\", (size_t)1024);\n auto h = Botan::HashFunction::create(\"SHA-3(256)\");\n CBC_Mode<CryptoPP::AES>::Encryption e;\n}\n"),
        ("Lib.java", "import org.jasypt.util.text.StrongTextEncryptor;\nimport com.jcraft.jsch.Session;\nimport com.google.crypto.tink.KeyTemplates;\nclass A { static final int N = 500;\n void f(Session s) {\n  SSLContext.getInstance(\"SSLv3\");\n  new PBEKeySpec(p, salt, N, 256);\n  SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA1\");\n  new StrongTextEncryptor();\n  Encryptors.stronger(p, q);\n  KeyTemplates.get(\"AES256_GCM\");\n  Signature.getInstance(\"1.2.840.113549.1.1.11\");\n  s.setConfig(\"kex\", \"diffie-hellman-group1-sha1\");\n } }\n"),
        ("lib.go", "package a\nimport \"golang.org/x/crypto/ssh\"\nvar c = ssh.Config{Ciphers: []string{\"aes128-cbc\", ssh.InsecureCipherRC4}}\n"),
        ("mode.go", "package a\nimport (\n\t\"crypto/aes\"\n\t\"crypto/cipher\"\n\t\"crypto/x509\"\n)\nfunc f(k []byte, o cipher.Block) {\n\tb, err := aes.NewCipher(k)\n\tcipher.NewGCM(b)\n\tm[1], x, b = 1, 2, 3\n\tcipher.NewCTR(o, k)\n\tt := x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA}\n}\n"),
        ("lib.rs", "use pbkdf2::pbkdf2_hmac;\nfn f() { pbkdf2_hmac::<sha2::Sha256>(p, s, NonZeroU32::new(64 * 1024).unwrap(), &mut k); bcrypt::hash(p, 4); }\n"),
        ("names.rs", "use {ring::{digest::{self as d, SHA256 as S}, signature::*}, hmac::Hmac, openssl::symm::*};\ntype M<D> = Hmac<D>; const A: &d::Algorithm = &S;\nmod a { use super::*; fn f<D: T>(x: &'static u8) { let m: M<sha2::Sha384> = Mac::new(k); M::<D>::new(k); d::digest(A, x);\n  UnparsedPublicKey::new(match x { 1 => &ED25519, _ => &ECDSA_P256_SHA256_ASN1 }, p); <M<sha1::Sha1> as Mac>::new(k);\n  encrypt(Cipher::aes_128_cbc(), k, None, |a, b| c); rustls::ClientConfig::builder(); } }\nuse snow; static N: &str = \"Noise_XX_25519_AESGCM_SHA256\";\n"),
        ("lib.sh", "curl --tlsv1.0 --ciphers AES128-SHA h\nssh -c aes128-cbc -oKexAlgorithms=+diffie-hellman-group14-sha1 h\n"),
    ]
    .map(|(name, text)| (name, text.as_bytes().to_vec()))
    .to_vec()
}

/// A signed OpenPGP message under compression, as gpg writes it.
fn compressed_message() -> Vec<u8> {
    let one_pass = [0xc4, 13, 3, 0, 2, 1, 1, 2, 3, 4, 5, 6, 7, 8, 1];
    let literal = [0xcb, 8, b'b', 0, 0, 0, 0, 0, b'h', b'i'];
    let packets = [&one_pass[..], &literal].concat();
    let mut file = vec![0xa3, 1];
    file.extend(miniz_oxide::deflate::compress_to_vec(&packets, 6));
    file
}

/// A package with one setting in it and one program.
fn debian_package() -> Vec<u8> {
    use archive::testing::{debian, gzip, tar};
    let program = readers::program::calling(&["MD5_Init"]);
    let files: [(&str, &[u8]); 2] = [
        ("./etc/a.conf", b"ssl_protocols TLSv1;\n"),
        ("./usr/bin/a", &program),
    ];
    let control = gzip(None, &tar(&[("./md5sums", b"")]));
    debian(&[
        ("control.tar.gz", &control),
        ("data.tar.gz", &gzip(None, &tar(&files))),
    ])
}

pub(crate) fn examples() -> Vec<(&'static str, Vec<u8>)> {
    let mut list = common_examples();
    list.extend(crate::readers::oldkeys::tests::all_kinds());
    list.extend(archive::old_kinds());
    list.extend(crate::readers::program::dex_tests::in_archives());
    list.extend(code_of_more_languages());
    list.extend(switched_off_and_commands_inside());
    list.extend(code_of_libraries());
    let key = pem("RSA PRIVATE KEY", &der_like());
    for (name, form) in [
        ("fw.hex", crate::parse::memory::Form::IntelHex),
        ("fw.s19", crate::parse::memory::Form::SRecords),
    ] {
        let text = crate::parse::memory::written(form, &[(0x0800_0000, &key)]);
        list.push((name, text.into_bytes()));
    }
    list.extend(archive::zstandard_examples());
    list.extend(archive::disk_images());
    list.extend(archive::behind_examples());
    list.extend(archive::ar_examples());
    list.push(("tool.deb", debian_package()));
    list.extend(readers::winreg::examples());
    list.extend(readers::packages::tests::examples());
    list
}

/// A program in each language that is read by the calls of its libraries.
fn code_of_more_languages() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("call.lua", "local digest = require \"openssl.digest\"\nlocal d = digest.new(\"sha1\") -- [[ md5 ]]\n"),
        ("call.tcl", "package require md5\nset d [::md5::md5 -hex $text] ;# {a}\n"),
        ("call.erl", "-module(a).\nf(D) -> crypto:hash(sha, D). % 'x'\n"),
        ("call.ex", "def f(d), do: :crypto.hash(:md5, d) |> Base.encode16() # ~s(x)\n"),
        ("call.R", "library(digest)\nx <- digest(y, algo = \"sha1\") # r\"(x)\"\n"),
        ("call.jl", "using SHA\nx = sha256(\"a $(b)\") #= sha1 =#\n"),
        ("call.hs", "import Crypto.Hash\nf x = hash x :: Digest MD5 {- SHA1 -}\n"),
        ("call.adb", "with GNAT.MD5;\nprocedure A is begin Put (GNAT.MD5.Digest (\"a\")); end A;\n"),
        ("call.dart", "import 'package:crypto/crypto.dart';\nfinal d = sha1.convert(utf8.encode('$a'));\n"),
        ("call.tsx", "import crypto, { createHash as h } from 'node:crypto';\nconst A = { name: 'HMAC', hash: 'SHA-1' } as const;\nexport const B = ({ a }: P) => <p title={`${a}`}>h('md5') {h('md5')} <b.c d /></p>;\ncrypto.subtle.sign({ ...A }, k, d);\n"),
        ("call.vue", "<template><p>{{ a }}</p></template>\n<script setup lang=\"ts\">\nconst { pki } = require('node-forge');\npki.rsa.generateKeyPair({ bits: 1024 });\n</script>\n"),
        ("token.py", "import jwt\nA = [\"RS256\", \"none\"]\njwt.decode(t, k, algorithms=A)\njwt.encode(c, k, headers={\"alg\": \"HS256\"})\n"),
        ("token.php", "<?php use Lcobucci\\JWT\\Signer\\{Rsa\\Sha256 as S, Hmac};\n$a = new S(); $b = new Hmac\\Sha384();\n"),
        ("token.rb", "require 'jwt'\nJWT.decode t, k, true, { algorithms: ['HS256', 'ES256'] }\n"),
        ("token.go", "package a\nimport \"github.com/golang-jwt/jwt/v5\"\nfunc f() { jwt.Parse(t, k, jwt.WithValidMethods([]string{\"RS256\"})) }\n"),
        ("token.cs", "using Microsoft.IdentityModel.Tokens;\nvar p = new P { ValidAlgorithms = new[] { \"RS256\" }, RequireSignedTokens = false };\n"),
        ("pq.c", "#include <sodium.h>\nvoid f(void) { OQS_KEM_new(OQS_KEM_alg_ml_kem_768); MLKEM768_encap(c, s, &p);\n  wc_falcon_set_level(&k, 1); PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(p, s); crypto_kem_enc(c, s, p); }\n"),
        ("pq.go", "package a\nimport (\n\t\"crypto/hpke\"\n\t\"github.com/open-quantum-safe/liboqs-go/oqs\"\n)\nfunc f() { k := oqs.KeyEncapsulation{}; k.Init(\"ML-KEM-512\", nil); hpke.MLKEM768X25519() }\n"),
        ("pq.java", "import org.bouncycastle.a;\nclass A { void f() { new XWingKEMExtractor(k); g(CMCEParameterSpec.mceliece460896f); } }\n"),
        ("pq.rs", "use pqcrypto_kyber::kyber512::*;\nuse ml_dsa::MlDsa65;\nfn f() { let (p, s) = keypair(); K::<MlDsa65>::generate(); }\n"),
        ("pq.py", "import oqs\nwith oqs.KeyEncapsulation(\"FrodoKEM-976-AES\") as c: pass\n"),
        ("pq.mjs", "import { ml_dsa65, ml_dsa65 as d } from '@noble/post-quantum/ml-dsa.js';\nd.prehash(sha512); ml_dsa65.keygen();\n"),
        ("call.abap", "* a\nCALL FUNCTION 'MD5_CALCULATE_HASH_FOR_CHAR'\n  EXPORTING data = lv_text.\n"),
        ("call.py", "import ssl\nfrom cryptography.hazmat.primitives.ciphers import Cipher, algorithms as a, modes\nc = Cipher(a.AES(b'k' * 32), modes.CBC(iv))\nx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nx.verify_mode = ssl.CERT_NONE\n"),
        ("call.cs", "using static System.Security.Cryptography.SHA256;\nclass A { byte[] k = new byte[256 / 8]; void F(RSA r) { var a = new AesGcm(k);\nr.Encrypt(d, RSAEncryptionPadding.CreateOaep(HashAlgorithmName.SHA256));\nh.ServerCertificateCustomValidationCallback = (a, b) => { return true; }; } }\n"),
        ("call.vb", "Sub F(ByVal s As Byte())\nDim k As Byte() = New Byte(31) {}\nDim a As New AesGcm(k)\na.Mode = CipherMode.ECB\nEnd Sub\n"),
        ("call.ps1", "$k = [RandomNumberGenerator]::GetBytes(16)\n$a = [System.Security.Cryptography.AesGcm]::new($k)\n[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072\n"),
    ]
    .map(|(name, text)| (name, text.as_bytes().to_vec()))
    .to_vec()
}

/// Settings that switch TLS off, and files with commands between other text.
fn switched_off_and_commands_inside() -> Vec<(&'static str, Vec<u8>)> {
    [
        ("off/httpd.conf", "SSLProtocol all\n<VirtualHost *:443>\nSSLEngine off\nSSLCipherSuite RC4-SHA\n</VirtualHost>\n"),
        ("off/proftpd.conf", "<Global>\nTLSEngine off\nTLSProtocol SSLv3\n</Global>\n"),
        ("off/postgresql.conf", "ssl off\nssl_ciphers 'RC4-MD5'\nlisten_addresses = '*'\n"),
        ("off/my.cnf", "[mysqld]\nskip_ssl\ntls_version=TLSv1\n"),
        ("off/mongod.conf", "net:\n  tls:\n    mode: disabled\n    disabledProtocols: TLS1_0\n"),
        ("off/traefik.yml", "tls:\n  options:\n    old:\n      maxVersion: VersionTLS11\n"),
        ("Dockerfile", "FROM a\nRUN openssl md5 a \\\n  && [\"a\"]\nRUN <<EOF\nsha1sum a\nEOF\nCMD [\"md5sum\", \"a\"]\n"),
        ("Makefile", "A := $(shell md5sum a)\nb: c ; @openssl sha1 $@\n\techo $$(sha1sum ${A}) \\\n\t  a\n"),
        ("ci.yml", "a:\n  - run: |\n      openssl md5 '${{ a }}'\n    shell: bash\n  - run: \"sha1sum \\\"a\\\"\"\nscript: [md5sum a, 'b']\n"),
        ("page.html", "<p>a</p><script type='module'>\ncrypto.subtle.digest('SHA-1', a)\n</script><script src=a></script>\n"),
        ("Jenkinsfile", "node { sh 'md5sum a'\nsh(script: \"\"\"sha1sum a\n\"\"\") } // b\n"),
        ("unit.service", "[Service]\nExecStart=-/usr/bin/openssl md5 \\\n  a\nExecStop=/bin/sh -c 'sha1sum a'\n"),
        ("crontab", "0 1 * * * root md5sum a%b\n@daily sha1sum a\n"),
        ("Vagrantfile", "a \"shell\", inline: \"md5sum a\"\nb inline: <<-SHELL\n  sha1sum a\nSHELL\n"),
        ("certificate.ps1", "$p = @{ KeyLength = 1024 }\nNew-SelfSignedCertificate @p -HashAlgorithm SHA1\n"),
    ]
    .map(|(name, text)| (name, text.as_bytes().to_vec()))
    .to_vec()
}

/// Parameters over a finite field: three integers of these sizes in bytes.
fn field_parameters(sizes: [usize; 3]) -> Vec<u8> {
    let integers: Vec<Vec<u8>> = sizes
        .into_iter()
        .map(|size| crate::parse::derw::element(0x02, &vec![0x5A; size]))
        .collect();
    let parts: Vec<&[u8]> = integers.iter().map(Vec::as_slice).collect();
    crate::parse::derw::sequence(&parts)
}

fn common_examples() -> Vec<(&'static str, Vec<u8>)> {
    let jwt_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
    let jwt_claims = URL_SAFE_NO_PAD.encode(br#"{"sub":"x","exp":1900000000}"#);
    let jwe_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RSA-OAEP-256","enc":"A256GCM"}"#);
    let filler = URL_SAFE_NO_PAD.encode([7u8; 48]);
    let inner_pem = pem("PRIVATE KEY", &der_like());
    vec![
        ("key.pem", pem("RSA PRIVATE KEY", &der_like())),
        ("cert.pem", pem("CERTIFICATE", &der_like())),
        ("enc.pem", b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\nQUJDREVGR0hJSktMTU5PUA==\n-----END RSA PRIVATE KEY-----\n".to_vec()),
        ("dsa.pem", pem("DSA PARAMETERS", &field_parameters([128, 20, 128]))),
        ("dhx.pem", pem("X9.42 DH PARAMETERS", &field_parameters([256, 256, 28]))),
        ("template.key", b"-----BEGIN PRIVATE KEY-----\n{{ .Values.tls.key }}\n-----END PRIVATE KEY-----\n".to_vec()),
        ("example.crt", b"-----BEGIN CERTIFICATE-----\nMIIDdzCCAl+gAwIBAgIE<snip>\n[...]\n-----END CERTIFICATE-----\n".to_vec()),
        ("eve.json", b"{\"timestamp\":\"2026-01-01T00:00:00.000000+0000\",\"event_type\":\"tls\",\"dest_ip\":\"192.0.2.1\",\"dest_port\":443,\"tls\":{\"version\":\"TLS 1.2\",\"server_handshake\":{\"version\":\"TLS 1.2\",\"cipher\":49199}}}\n".to_vec()),
        ("eve.json", b"{\"timestamp\":\"2026-01-01T00:00:00.000000+0000\",\"event_type\":\"ike\",\"src_ip\":\"192.0.2.1\",\"src_port\":500,\"dest_ip\":\"192.0.2.9\",\"dest_port\":500,\"ike\":{\"version_major\":1,\"init_spi\":\"01\",\"alg_enc\":\"EncDesCbc\",\"alg_dh\":\"GroupModp2048Bit\",\"payload\":[\"SecurityAssociation\"]}}\n{\"timestamp\":\"2026-01-01T00:00:01.000000+0000\",\"event_type\":\"krb5\",\"src_ip\":\"192.0.2.1\",\"src_port\":88,\"dest_ip\":\"192.0.2.9\",\"dest_port\":500,\"krb5\":{\"msg_type\":\"KRB_TGS_REP\",\"encryption\":\"rc4-hmac\"}}\n{\"timestamp\":\"2026-01-01T00:00:02.000000+0000\",\"event_type\":\"ssh\",\"src_ip\":\"192.0.2.9\",\"src_port\":500,\"dest_ip\":\"192.0.2.1\",\"dest_port\":22,\"ssh\":{\"client\":{\"proto_version\":\"2.0\"},\"server\":{\"proto_version\":\"2.0\"}}}\n".to_vec()),
        ("kerberos.log", b"{\"ts\":1.5,\"id.orig_h\":\"192.0.2.9\",\"id.orig_p\":500,\"id.resp_h\":\"192.0.2.1\",\"id.resp_p\":88,\"request_type\":\"TGS\",\"success\":true,\"cipher\":\"rc4-hmac\"}\n".to_vec()),
        ("encryption.yaml", b"kind: EncryptionConfiguration\nresources:\n  - resources:\n      - secrets\n    providers:\n      - aescbc:\n          keys: []\n      - identity: {}\n".to_vec()),
        ("key.der", der_like()),
        ("id.pub", ssh_public_line()),
        ("ssh.key", pem("OPENSSH PRIVATE KEY", b"openssh-key-v1\0\0\0\0\x04none\0\0\0\x04none\0\0\0\0\0\0\0\x01")),
        ("pgp.asc", pem("PGP PUBLIC KEY BLOCK", &[0x99, 0x00, 0x0D, 0x04, 0x65, 0, 0, 0, 0x01, 0x00, 0x08, 0xC3, 0x00, 0x11, 0x01, 0x00, 0x01])),
        ("pgp.bin", vec![0xC6, 0x0D, 0x04, 0x65, 0, 0, 0, 0x16, 0x00, 0x08, 0x2B, 0x06, 0x01, 0x04, 0x01]),
        ("file.age", b"age-encryption.org/v1\n-> X25519 QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5\n--- QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5\n\x01\x02\x03".to_vec()),
        ("store.jks", vec![0xFE, 0xED, 0xFE, 0xED, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 3, b'k', b'e', b'y', 0, 0, 1, 0x8B, 0, 0, 0, 0, 0, 0, 0, 0x20]),
        ("key.jwk", format!("{{\"keys\":[{{\"kty\":\"RSA\",\"n\":\"{filler}\",\"e\":\"AQAB\",\"d\":\"{filler}\",\"x5c\":[\"AAAA\"]}},{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{filler}\",\"y\":\"{filler}\"}},{{\"kty\":\"EC\",\"crv\":\"P-192\",\"x\":\"{filler}\",\"y\":\"{filler}\"}},{{\"kty\":\"EC\",\"crv\":\"P-193\",\"x\":\"{filler}\",\"y\":\"{filler}\"}},{{\"kty\":\"oct\",\"k\":\"{filler}\"}}]}}").into_bytes()),
        ("token.txt", format!("a={jwt_header}.{jwt_claims}.{filler}\nb={jwe_header}.{filler}.{filler}.{filler}.{filler}\n").into_bytes()),
        ("jwe.json", format!("{{\"protected\":\"{jwe_header}\",\"recipients\":[{{\"header\":{{\"alg\":\"A256KW\"}},\"encrypted_key\":\"{filler}\"}}],\"ciphertext\":\"{filler}\"}}").into_bytes()),
        ("eth.json", br#"{"address":"00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3","crypto":{"cipher":"aes-128-ctr","ciphertext":"aabb","kdf":"scrypt","kdfparams":{"n":262144,"r":8,"p":1}},"version":3}"#.to_vec()),
        ("nginx.conf", b"http {\n server {\n  ssl_protocols TLSv1 TLSv1.3;\n  ssl_ciphers ECDHE-RSA-AES256-GCM-SHA384:HIGH:!aNULL;\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n }\n}\n".to_vec()),
        ("haproxy.cfg", b"global\n  ssl-default-bind-options ssl-min-ver TLSv1.2\nfrontend a\n  bind :443 ssl crt /x ciphers ECDHE-RSA-AES128-GCM-SHA256 curves X25519\n".to_vec()),
        ("envoy.yaml", b"tls_params:\n  tls_minimum_protocol_version: TLSv1_2\n  cipher_suites:\n  - \"[ECDHE-ECDSA-AES128-GCM-SHA256|ECDHE-ECDSA-CHACHA20-POLY1305]\"\n  ecdh_curves:\n  - X25519\n".to_vec()),
        ("java.security", b"jdk.tls.disabledAlgorithms=SSLv3, TLSv1, RC4, \\\n  DES, anon, NULL\n".to_vec()),
        ("database.properties", b"a=jdbc:mysql://h/d?useSSL=false\nb=postgres://localhost/d?sslmode=disable\nc=mongodb://h,i/?tls=false\n".to_vec()),
        ("sshd_config", b"KexAlgorithms +mlkem768x25519-sha256,curve25519-sha256\nCiphers aes256-gcm@openssh.com\nMatch User a\n  PubkeyAcceptedAlgorithms ssh-ed25519\n".to_vec()),
        ("ipsec.conf", b"conn a\n  keyexchange=ikev2\n  ike=aes256gcm16-prfsha384-x25519-ke1_mlkem768,aes256-sha256-modp2048!\n  esp=aes256gcm16-ecp384\n".to_vec()),
        ("swanctl.conf", b"connections {\n a {\n  proposals = aes256-sha256-ecp256, default\n  children {\n   b {\n    esp_proposals = aes256gcm16-x25519\n   }\n  }\n }\n}\n".to_vec()),
        ("server.ovpn", b"tls-version-min 1.2\ntls-cipher TLS-ECDHE-RSA-WITH-AES-256-GCM-SHA384\ndata-ciphers AES-256-GCM:BF-CBC\nauth SHA1\n".to_vec()),
        ("wg0.conf", format!("[Interface]\nPrivateKey = {}\n[Peer]\nPublicKey = {}\nPresharedKey = {}\n", STANDARD.encode([1u8; 32]), STANDARD.encode([2u8; 32]), STANDARD.encode([3u8; 32])).into_bytes()),
        ("krb5.conf", b"[libdefaults]\n permitted_enctypes = aes256-cts rc4-hmac des3\n allow_weak_crypto = true\n".to_vec()),
        ("krb5.keytab", keytab()),
        ("zone.db", format!("example.test. IN DNSKEY 257 3 13 ( {}\n  {} ) ; key\nexample.test. IN DNSKEY 256 3 8 {}\n", STANDARD.encode([4u8; 32]), STANDARD.encode([5u8; 32]), STANDARD.encode([3u8, 1, 0, 1, 0xC3, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9])).into_bytes()),
        ("K.private", b"Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\nModulus: w6WlpaWlpaWlpaWlpaWlpQ==\nPrivateExponent: d3d3d3d3\n".to_vec()),
        ("shadow", b"root:$6$rounds=5000$saltsalt$AAAAAAAAAAAAAAAAAAAAAAAA:1:0:9:7:::\nold:$1$saltsalt$BBBBBBBBBBBBBBBBBBBBBB:1::::::\nu:{SSHA}CCCCCCCCCCCCCCCCCCCCCCCCCCCC\nd:abJnggxhB/yWI:1::::::\n".to_vec()),
        ("cdn.tf", b"resource \"aws_cloudfront_distribution\" \"a\" {\n  enabled = true\n  viewer_certificate {\n    minimum_protocol_version = \"TLSv1.2_2021\"\n  }\n}\nresource \"aws_load_balancer_policy\" \"b\" {\n  policy_attribute {\n    name  = \"Reference-Security-Policy\"\n    value = \"ELBSecurityPolicy-2015-05\"\n  }\n}\n".to_vec()),
        ("template.yaml", b"Resources:\n  A:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n      SslPolicy: ELBSecurityPolicy-2016-08\n  B:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        ViewerCertificate:\n          MinimumProtocolVersion: TLSv1_2016\n".to_vec()),
        ("stack.json", br#"{"Resources":{"A":{"Type":"AWS::ElasticLoadBalancing::LoadBalancer","Properties":{"Policies":[{"Attributes":[{"Name":"Reference-Security-Policy","Value":"ELBSecurityPolicy-2015-03"}]}]}},"B":{"Type":"AWS::ElasticLoadBalancingV2::Listener","Properties":{"SslPolicy":{"Ref":"P"}}}}}"#.to_vec()),
        ("vault.yml", b"$ANSIBLE_VAULT;1.1;AES256\n62313365396662343061393464336163\n".to_vec()),
        ("backup.enc", b"Salted__\x01\x02\x03\x04\x05\x06\x07\x08ciphertextciphertext".to_vec()),
        ("secret.yaml", format!("kind: Secret\ndata:\n  tls.key: {}\n", STANDARD.encode(&inner_pem)).into_bytes()),
        ("db.kdbx", kdbx()),
        ("disk1.img", luks1()),
        ("disk2.img", luks2()),
        ("enc.zip", encrypted_zip()),
        ("doc.pdf", b"%PDF-1.6\n12 0 obj\n<< /Filter /Standard /V 4 /R 4 /Length 128 /CF << /StdCF << /CFM /AESV2 >> >> >>\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 12 0 R >>\n%%EOF\n".to_vec()),
        ("app.jar", arch::zip_deflated(&[("META-INF/key.pem", &inner_pem), ("a/b.conf", b"ssl_protocols TLSv1;\n")])),
        ("old.tar", old_tar()),
        ("db.auth", signed_update()),
        ("signed.gpg", compressed_message()),
        ("server.go", b"conf := &tls.Config{\n\tMinVersion: tls.VersionTLS10,\n\tCurvePreferences: []tls.CurveID{tls.X25519},\n\tCipherSuites: []uint16{\n\t\ttls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,\n\t},\n}\n".to_vec()),
        ("files.tar", arch::tar(&[("etc/id.pub", &ssh_public_line()), ("etc/shadow", b"root:$1$saltsalt$BBBBBBBBBBBBBBBBBBBBBB:1::::::\n")])),
        ("files.tgz", arch::gzip(Some("files.tar"), &arch::tar(&[("k.pem", &inner_pem)]))),
        ("db-d719b2cb-3d3a-4596-a3bc-dad00e67656f", uefi_variable()),
        ("gnutls.config", b"[global]\noverride-mode = allowlist\n\n[overrides]\ntls-enabled-group = GROUP-X25519-MLKEM768\ntls-enabled-cipher = AES-256-GCM\ntls-enabled-kx = ECDHE-RSA\nsecure-sig = RSA-SHA1\nenabled-version = TLS1.3\nenabled-version = TLS1.0\n".to_vec()),
        ("sequoia.config", b"[hash_algorithms]\nsha1.collision_resistance = \"never\"\nsha1.second_preimage_resistance = 2031-01-01\nsha256 = \"always\"\ndefault_disposition = \"never\"\n[asymmetric_algorithms]\nrsa2048 = \"always\"\nmldsa65-ed25519 = \"always\"\n".to_vec()),
        ("DEFAULT.PFL", b"ssl/ciphersuites = 918:PFS:HIGH:!eNULL:+e3DES::EC_P256\nsnc/enable = 1\nsnc/data_protection/use = 9\nlogin/password_downwards_compatibility = 5\nicm/ssl_config_1 = CRED=a.pse,CIPHERS=HIGH:EXPORT\n".to_vec()),
        ("pkcs11.txt", b"library=\nname=NSS Internal PKCS #11 Module\nNSS=Flags=internal,FIPS slotParams=(1={slotFlags=[ECC,RSA,RC4,MD5] askpw=any timeout=30})\n".to_vec()),
        ("openssl.cnf", b"openssl_conf = a\n[a]\nalg_section = b\nproviders = c\n[b]\nrh-allow-sha1-signatures = yes\n[c]\nlegacy = d\n[d]\nactivate = 1\n".to_vec()),
        ("key.sth", vec![0xA5u8; 129]),
        ("app.apk", crate::readers::apk::tests::example()),
        ("nss.config", b"name=Policy\nconfig=\"disallow=ALL allow=HMAC-SHA1:mlkem768x25519:aes256-gcm/ssl:des-ede3-cbc/pkcs12:RSA/ssl-key-exchange:RSA-PSS:tls-version-min=tls1.0:RSA-MIN=1024\"\n".to_vec()),
        ("pubring.kbx", keybox()),
        ("0123456789abcdef0123456789abcdef01234567.key", gnupg_key()),
        (
            "metadata.xml",
            format!("<KeyInfo><X509Data>{}</X509Data></KeyInfo>\n", STANDARD.encode(rsa_public_key())).into_bytes(),
        ),
        ("firmware.bin", binary_with_key()),
        ("backup.sql.enc", vec![0xFFu8; 64]),
    ]
}

/// The limits of these tests: the deep scan is on, so that the reader that
/// searches binary files sees every damaged file too.
fn deep_limits() -> Limits {
    Limits {
        deep: true,
        ..Limits::default()
    }
}

/// Hand one file to every reader and, when it is an archive, open it and
/// hand every file inside to the readers too. Returns whether anything
/// failed.
fn read_everything(name: &str, bytes: Vec<u8>, limits: &Limits) -> bool {
    let cx = Ctx {
        limits,
        now_unix: 1_800_000_000,
    };
    catch_unwind(AssertUnwindSafe(|| {
        let mut view = FileView::from_bytes(name, bytes, limits);
        let _ = readers::read_file(&mut view, &cx);
        if let Ok(Some(kind)) = archive::detect(&mut view) {
            let mut budget = Budget::new(limits);
            let mut hits = BTreeSet::new();
            let _ = archive::entries(
                &mut view,
                kind,
                limits,
                &mut budget,
                &mut hits,
                &mut |inner: &str, content: Vec<u8>| {
                    let mut inner_view =
                        FileView::from_bytes(&format!("{name}!/{inner}"), content, limits);
                    let _ = readers::read_file(&mut inner_view, &cx);
                },
            );
        }
    }))
    .is_err()
}

/// Writes every example as a seed for the fuzz target `readers`: the file
/// name, a line break, the content. Run it by name:
/// `QNSQY_CBOM_SEED_DIR=fuzz/corpus/readers cargo test --lib write_fuzz_seeds -- --ignored`.
#[test]
#[ignore = "writes files: run it by name to make seeds for the fuzz target"]
fn write_fuzz_seeds() {
    let Ok(dir) = std::env::var("QNSQY_CBOM_SEED_DIR") else {
        return;
    };
    std::fs::create_dir_all(&dir).unwrap();
    for (index, (name, bytes)) in examples().into_iter().enumerate() {
        let mut seed = format!("{name}\n").into_bytes();
        seed.extend(bytes);
        std::fs::write(
            std::path::Path::new(&dir).join(format!("seed-{index:02}")),
            seed,
        )
        .unwrap();
    }
}

/// Files that say one thing without end. Each of them took from half a minute
/// to hours when its reader looked at the whole file for each of its parts.
#[test]
fn a_file_that_repeats_itself_is_read_in_bounded_time() {
    let many = |unit: &str, times: usize| unit.repeat(times);
    let circle: String = (0..20_000)
        .map(|n| {
            format!(
                "conn c{n}\n  also=c{}\n  ike=3des-md5-modp1024\n",
                (n + 1) % 20_000
            )
        })
        .collect();
    let imports: String = (0..20_000).map(|n| format!("import oqs{n}\n")).collect();
    let calls = many(
        "with oqs.KeyEncapsulation(\"ML-KEM-768\") as c: pass\n",
        4_000,
    );
    let perl =
        "my $s = IO::Socket::SSL->new(PeerAddr => $h, SSL_verify_mode => SSL_VERIFY_NONE);\n";
    let files = [
        ("bigip.conf", many("auth user filler {\n", 60_000)),
        ("ipsec.conf", circle),
        ("a.py", format!("import oqs\n{imports}{calls}")),
        (
            "a.pl",
            format!("use IO::Socket::SSL;\n{}", many(perl, 12_000)),
        ),
        (
            "app.ica",
            format!("[App]\n{}", many("MinimumTLS=1.0\n", 150_000)),
        ),
        (
            "old.pmod",
            many("cipher = 3DES-CBC+ -AES-128-CBC\n", 60_000),
        ),
        (
            "kms.json",
            format!(
                "{{\"KeyMetadata\": \"x\", \"cipher\": [{}1]}}",
                many("aes-x, ", 200_000)
            ),
        ),
        (
            "Cargo.toml",
            format!("[dependencies]\nsha2 = \"0.10\"\n{}", many("a\n", 190_000)),
        ),
    ];
    let limits = Limits::default();
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    for (name, text) in files {
        let started = crate::worktime::used();
        let mut view = FileView::from_bytes(name, text.into_bytes(), &limits);
        let (found, error) = readers::read_file(&mut view, &cx);
        assert!(error.is_none(), "{name}");
        assert!(found.assets.len() <= crate::model::MOST_IN_A_FILE, "{name}");
        let took = crate::worktime::used() - started;
        assert!(took.as_secs() < 40, "{name}: {took:?}");
    }
}

#[test]
fn repeated_and_nested_code_has_bounded_cost_in_every_language() {
    use std::time::Duration;
    // A custom name disables the quick rejection of files. Exercise the
    // splitter and call reader even for languages with no import statement.
    let limits = Limits {
        functions: crate::knowledge::custom::Functions::parse(
            br#"{"functions":[{"name":"sample_call","algorithm":"SHA-256"}]}"#,
            "test",
        )
        .unwrap(),
        ..Limits::default()
    };
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    for ext in [
        "c", "java", "py", "go", "rs", "js", "cs", "vb", "php", "pl", "rb", "pas", "cbl", "sql",
        "sh", "ps1", "rpgle", "pli", "rexx", "hlasm", "swift", "lua", "tcl", "dart", "erl", "ex",
        "r", "jl", "hs", "adb", "abap",
    ] {
        let (import, call, end, option) = match ext {
            "tcl" => (
                "package require tls\n",
                "[tls::init -ssl3 1 ",
                "]",
                "tls::init -ssl3 0\n",
            ),
            "lua" => (
                "local openssl = require 'openssl'\n",
                "openssl.hmac.new(",
                ", filler)",
                "-mode x\n",
            ),
            "r" => ("library(digest)\n", "digest(", ",algo='md5')", "-mode x\n"),
            "hs" => (
                "import Crypto.Hash hiding (SHA1)\n",
                "(hashWith MD5 ",
                ")",
                "-mode x\n",
            ),
            "c" => (
                "#include <wincrypt.h>\n",
                "sample_call(",
                ")",
                "CryptGenKey(h,AT_SIGNATURE,0,&k);\n",
            ),
            "jl" => ("using SHA: sha1 as h\n", "h(", ")", "-mode x\n"),
            "erl" => (
                "-import(crypto,[hash/2]).\n",
                "crypto:hash(md5,",
                ")",
                "ssl:connect(x,[{versions,[sslv3]}]).\n",
            ),
            "sh" => ("source file\n", "$(sample_call ", ")", "-mode x\n"),
            _ => ("import sample\n", "sample_call(", ")", "-mode x\n"),
        };
        let name = format!("input.{ext}");
        for n in [10, 100, 1_000, 10_000] {
            let input = import.repeat(n)
                + &call.repeat(n)
                + &"[".repeat(n)
                + "x"
                + &"]".repeat(n)
                + &end.repeat(n)
                + "\n"
                + &option.repeat(n);
            let mut view = FileView::from_bytes(&name, input.into_bytes(), &limits);
            let mut found = crate::model::Found::new();
            let start = crate::worktime::used();
            readers::code::read(&mut view, &cx, &mut found).unwrap();
            assert!(found.code_read, "{ext} at {n}");
            // Bound retained output by input size and by the per-file cap.
            assert!(
                found.assets.len() <= (2 * n + 1).min(20_000),
                "{ext} at {n}"
            );
            assert!(
                found.assets.capacity() * std::mem::size_of::<crate::model::Asset>()
                    <= 64 * 1024 * 1024,
                "{ext} at {n}"
            );
            let took = crate::worktime::used() - start;
            assert!(took < Duration::from_secs(5), "{ext} at {n} took {took:?}");
        }
    }
}

/// A limit can cut the entries of a scan at any place, also between two that
/// belong together. What is left is still a valid document.
#[test]
fn a_scan_that_is_cut_at_any_entry_gives_a_valid_document() {
    use crate::output::{render, Format, RenderOptions};
    let dir = tempfile::tempdir().unwrap();
    for (index, (name, bytes)) in examples().into_iter().enumerate() {
        let path = dir.path().join(format!("{index:03}")).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    let root = [dir.path().to_path_buf()];
    let mut options = crate::scan::ScanOptions::at(1_800_000_000);
    options.limits.deep = true;
    let all = crate::scan::scan(&root, &options).unwrap();
    assert!(!all.scan.limits_hit.contains(crate::limits::hit::ENTRIES));
    assert!(all.len() > 100, "{}", all.len());
    let written = RenderOptions {
        timestamp: "2027-01-15T08:00:00Z".to_string(),
        serial: None,
        reproducible: true,
        tool_sha256: None,
        findings_as_vulnerabilities: true,
    };
    let mut most = 1;
    while most < all.len() {
        options.limits.max_entries = most;
        let cut = crate::scan::scan(&root, &options).unwrap();
        assert!(
            cut.scan.limits_hit.contains(crate::limits::hit::ENTRIES),
            "{most}"
        );
        // What the scan adds itself, such as the parts of a hybrid, comes on top.
        assert!(
            cut.len() >= most.min(all.len()) / 2 && cut.len() < all.len(),
            "{most}"
        );
        for format in [Format::CycloneDx, Format::CycloneDx16, Format::Spdx301] {
            let document = render(&cut, format, &written);
            assert!(document.is_ok(), "{most}: {:?}", document.err());
        }
        most += 1 + most / 6;
    }
}

#[test]
fn every_example_is_read_as_it_is() {
    let limits = deep_limits();
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    let mut silent = Vec::new();
    for (name, bytes) in examples() {
        assert!(
            !read_everything(name, bytes.clone(), &limits),
            "{name} makes a reader fail"
        );
        // Each example is a real instance of its format: something is found
        // in it, on its own or inside it.
        let mut view = FileView::from_bytes(name, bytes, &limits);
        let (found, _) = readers::read_file(&mut view, &cx);
        if found.is_empty() && archive::detect(&mut view).unwrap().is_none() {
            silent.push(name);
        }
    }
    assert!(silent.is_empty(), "nothing was found in: {silent:?}");
}

#[test]
fn damaged_files_do_not_make_a_reader_fail() {
    let limits = Limits {
        // Small limits, so that a damaged archive cannot ask for much.
        archive_max_entry_bytes: 256 * 1024,
        archive_max_large_bytes: 512 * 1024,
        archive_max_total_bytes: 1024 * 1024,
        deep: true,
        ..Limits::default()
    };
    // One sequence goes through all examples, and four threads share the
    // reading, a hundred files at a time: each part begins where the sequence
    // stands at its first file. In a static program the threads take turns for
    // memory, and one is faster than four.
    let threads = if cfg!(target_env = "musl") { 1 } else { 4 };
    let examples = examples();
    let mut seq = Sequence(0x9E37_79B9_7F4A_7C15);
    let mut parts = Vec::new();
    for (name, example) in &examples {
        for first in (0..1500u32).step_by(100) {
            parts.push((name, example, first, seq.0));
            for _ in 0..100 {
                damage(example, &mut seq);
            }
        }
    }
    let next = AtomicUsize::new(0);
    let failures: Mutex<Vec<String>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let part = parts.get(next.fetch_add(1, Ordering::Relaxed));
                let Some(&(name, example, first, state)) = part else {
                    break;
                };
                let mut seq = Sequence(state);
                for round in first..first + 100 {
                    let damaged = damage(example, &mut seq);
                    if read_everything(name, damaged.clone(), &limits) {
                        let start = damaged.get(..damaged.len().min(96)).unwrap_or(&damaged);
                        failures.lock().unwrap().push(format!(
                            "{name}, round {round}, {} bytes: {}",
                            damaged.len(),
                            crate::parse::hex(start)
                        ));
                    }
                }
            });
        }
    });
    let runs = examples.len() * 1500;
    let mut failures = failures.into_inner().unwrap();
    failures.truncate(10);
    assert!(
        failures.is_empty(),
        "{} of {runs} damaged files made a reader fail:\n{}",
        failures.len(),
        failures.join("\n")
    );
    // SECURITY.md names this number.
    assert!(runs >= 150_000, "{runs}");
}

/// The files that say what a folder holds are read apart from the others: the
/// name of the operating system and the state of a git repository.
#[test]
fn damaged_system_files_and_repositories_do_not_fail() {
    let mut seq = Sequence(0xA076_1D64_78BD_642F);
    let apple = "System/Library/CoreServices/SystemVersion.plist";
    for (name, example) in [
        (
            "etc/os-release",
            &b"NAME=\"A B\"\nVERSION_ID='1.2'\nCPE_NAME=\"cpe:/o:a:b:1.2\"\n# c\nID=ab\n"[..],
        ),
        (
            apple,
            &b"<plist><dict><key>ProductName</key><string>macOS</string><key>ProductVersion</key>\
              <string>1.2</string></dict></plist>"[..],
        ),
    ] {
        assert!(crate::about::system::read(name, example, name).is_some());
        for _ in 0..1500 {
            let damaged = damage(example, &mut seq);
            let _ = crate::about::system::read(name, &damaged, name);
        }
    }
    let dir = tempfile::TempDir::new().unwrap();
    let git = dir.path().join(".git");
    std::fs::create_dir_all(git.join("refs/heads")).unwrap();
    let files = [
        ("HEAD", &b"ref: refs/heads/main\n"[..]),
        (
            "packed-refs",
            &b"# pack-refs with: peeled\n0123456789abcdef0123456789abcdef01234567 refs/heads/main\n"[..],
        ),
        (
            "config",
            &b"[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://a:FILLERSECRET@example.org/x.git\n"[..],
        ),
    ];
    for _ in 0..500 {
        for (name, example) in files {
            std::fs::write(git.join(name), damage(example, &mut seq)).unwrap();
        }
        if let Some(repository) = crate::about::repository::read(dir.path(), "x") {
            assert!(
                !repository.line().contains("FILLERSECRET"),
                "{repository:?}"
            );
        }
    }
}

#[test]
fn random_bytes_and_long_runs_of_one_byte() {
    let limits = deep_limits();
    let mut seq = Sequence(0x0123_4567_89AB_CDEF);
    let mut failures = Vec::new();
    for round in 0..3000u32 {
        let len = seq.below(600);
        let bytes: Vec<u8> = (0..len).map(|_| seq.next() as u8).collect();
        if read_everything("random.bin", bytes, &limits) {
            failures.push(round);
        }
    }
    // The first bytes of each format, followed by one repeated byte.
    for (name, example) in examples() {
        for fill in [0x00u8, 0xFF, 0x30, 0x80, b'A', b'\n', b'{', b'-'] {
            let mut bytes = example
                .get(..example.len().min(12))
                .unwrap_or(&example)
                .to_vec();
            bytes.extend(std::iter::repeat_n(fill, 70_000));
            if read_everything(name, bytes, &limits) {
                failures.push(u32::from(fill));
            }
        }
    }
    assert!(failures.is_empty(), "failed at: {failures:?}");
}

/// A public point that is not on its curve is no key that was read, in every
/// kind of file that holds one.
#[test]
fn a_point_that_is_not_on_its_curve_is_no_key_in_any_file() {
    use crate::parse::{derw, ecpoint};
    let good = ecpoint::sample::point(crate::model::Curve::P256, 0x11);
    let mut damaged = good.clone();
    damaged[40] ^= 0x10;
    let files = |point: &[u8]| -> Vec<(&'static str, Vec<u8>)> {
        let p256 = derw::oid("1.2.840.10045.3.1.7").unwrap();
        let ec = derw::oid("1.2.840.10045.2.1").unwrap();
        let spki = derw::sequence(&[&derw::sequence(&[&ec, &p256]), &derw::bit_string(point)]);
        let signed = derw::sequence(&[&derw::oid("1.2.840.10045.4.3.2").unwrap()]);
        let name = derw::sequence(&[]);
        let certificate = derw::sequence(&[
            &derw::sequence(&[
                &derw::element(0xa0, &[2, 1, 2]),
                &[2, 1, 5],
                &signed,
                &name,
                &derw::sequence(&[
                    &derw::element(0x17, b"250101000000Z"),
                    &derw::element(0x17, b"350101000000Z"),
                ]),
                &name,
                &spki,
            ]),
            &signed,
            &derw::bit_string(&[0x42; 70]),
        ]);
        let string = |bytes: &[u8]| {
            let length = u32::try_from(bytes.len()).unwrap();
            [&length.to_be_bytes()[..], bytes].concat()
        };
        let ssh = [
            string(b"ecdsa-sha2-nistp256"),
            string(b"nistp256"),
            string(point),
        ]
        .concat();
        let packet = [
            &[4, 0x60, 0, 0, 0, 19, 8][..],
            &[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7],
            &515u16.to_be_bytes(),
            point,
        ]
        .concat();
        let web = |bytes: &[u8]| URL_SAFE_NO_PAD.encode(bytes);
        vec![
            ("pub.pem", pem("PUBLIC KEY", &spki)),
            ("cert.der", certificate),
            (
                "key.jwk",
                format!(
                    r#"{{"kty":"EC","crv":"P-256","x":"{}","y":"{}"}}"#,
                    web(&point[1..33]),
                    web(&point[33..])
                )
                .into_bytes(),
            ),
            (
                "id.pub",
                format!("ecdsa-sha2-nistp256 {} test\n", STANDARD.encode(ssh)).into_bytes(),
            ),
            (
                "example.zone",
                format!(
                    "example.test. 3600 IN DNSKEY 257 3 13 {}\n",
                    STANDARD.encode(&point[1..])
                )
                .into_bytes(),
            ),
            (
                "key.gpg",
                [vec![0xc6, u8::try_from(packet.len()).unwrap()], packet].concat(),
            ),
        ]
    };
    let limits = Limits::default();
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    // Whether a key of the file is not read, and whether one names the curve.
    let keys = |name: &str, bytes: Vec<u8>| {
        let mut view = FileView::from_bytes(name, bytes, &limits);
        let (found, _) = readers::read_file(&mut view, &cx);
        let off_the_curve = found.assets.iter().any(|a| {
            a.properties.get("read").map(String::as_str) == Some("false")
                && a.properties
                    .get("read.reason")
                    .is_some_and(|why| why == "the public point is not on the curve P-256")
        });
        let on_it = found
            .assets
            .iter()
            .any(|a| a.name.contains("P-256") && a.name.contains("public key"));
        (off_the_curve, on_it)
    };
    for (name, bytes) in files(&good) {
        assert_eq!(keys(name, bytes), (false, true), "{name}");
    }
    for (name, bytes) in files(&damaged) {
        // A DNSKEY record names its algorithm, curve and hash by a number.
        let stated = name == "example.zone";
        assert_eq!(keys(name, bytes), (true, stated), "{name}");
    }
}
