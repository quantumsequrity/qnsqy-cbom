//! JavaScript and TypeScript: which names count, and what the calls say.

use super::split::split;
use super::tests::{finds, scanned, NOW};
use super::{markup, packages, passwords, Code, Language, HASH_AT_RUN_TIME, HASH_IS_OPEN};
use crate::model::Severity;
use crate::scan::ScanOptions;

fn js(text: &str) -> Vec<String> {
    finds(Language::JavaScript, text)
}

/// The algorithms of a text of one line.
fn names(text: &str) -> Vec<String> {
    js(text)
        .into_iter()
        .map(|find| {
            find.rsplit_once('@')
                .map_or(find.clone(), |f| f.0.to_string())
        })
        .collect()
}

const NONE: [&str; 0] = [];

#[test]
fn a_name_is_followed_from_the_module_that_it_is_from() {
    for text in [
        "import { createHash } from 'crypto'; createHash('md5')",
        "import { createHash as h } from \"node:crypto\"; h('md5')",
        "import crypto from 'crypto'; crypto.createHash('md5')",
        "import * as c from 'crypto'; c.createHash('md5')",
        "import c, { sign } from 'crypto'; c.createHash('md5')",
        "import c = require('crypto'); c.createHash('md5')",
        "const c = require('crypto'); c.createHash('md5')",
        "const { createHash: h, sign } = require('node:crypto'); h('md5')",
        "const h = require('crypto').createHash; h('md5')",
        "const h = require('create-hash'); h('md5')",
        "require('crypto').createHash('md5')",
        "const c = await import('node:crypto'); c.createHash('md5')",
        "const { createHash } = await import('node:crypto'); createHash('md5')",
        "(await import('node:crypto')).createHash('md5')",
        "const c = require('crypto'), h = c.createHash; h('md5')",
        "let c; try { c = require('crypto') } catch { c = null } c.createHash('md5')",
        "var _crypto = _interopRequireDefault(require('crypto')); _crypto.default.createHash('md5')",
        "const crypto_1 = require('crypto'); (0, crypto_1.createHash)('md5')",
        "const crypto_1 = __importDefault(require('crypto')); crypto_1.default.createHash('md5')",
        "import { webcrypto as w } from 'crypto'; w.subtle.digest('MD5', d)",
        "const h = 'md5'; const c = require('crypto'); c.createHash(h)",
        "const A = { hash: 'md5' }; require('crypto').createHash(A.hash)",
        "const A = Object.freeze({ of: { file: 'md5' } }); require('crypto').createHash(A.of.file)",
        "import md5 from 'md5'; md5(text)",
        "import CryptoJS from 'crypto-js'; CryptoJS.MD5(text)",
        "import MD5 from 'crypto-js/md5'; MD5(text)",
        "import { MD5 as m } from 'crypto-js'; m(text)",
        "define(['crypto-js/md5'], function (m) { return m(text); })",
        "import { md5 } from '@noble/hashes/legacy.js'; md5(data)",
        "import forge from 'node-forge'; forge.md.md5.create()",
        "import { md } from 'node-forge'; md.md5.create()",
        "forge.md.md5.create()",
    ] {
        assert_eq!(names(text), ["MD5"], "{text}");
    }
}

#[test]
fn a_name_of_another_module_or_of_the_file_is_none_of_a_library() {
    for text in [
        "import { createHash } from './mine'; createHash('md5')",
        "import { generateKeyPair } from './hybrid'; generateKeyPair('ml-kem-768')",
        "import { sign } from './envelope'; sign('sha256', data, key)",
        "import { hash } from 'object-hash'; hash('md5', x)",
        "const md5 = (x) => x; md5(1)",
        "const createHash = (a) => a; createHash('md5')",
        "function createHash(a) { return a } createHash('md5')",
        "class A { createHash(a) { return a } b() { return this.createHash('md5') } }",
        "import { sha256 } from './tools'; sha256(x)",
        "import { sha256 } from '@noble/hashes/sha2.js'; function f(sha256) { return sha256(x) }",
        "import { sha256 } from '@noble/hashes/sha2.js'; const f = sha256 => sha256(x);",
        "import { gcm } from './camera'; gcm(key, nonce)",
        "const forge = { md: { md5: { create() {} } } }; forge.md.md5.create()",
        "import { hash } from 'crypto'; { const hash = make(); hash('md5', x) }",
        "sign('RSA-SHA1', data, key)",
        "hash('md5')",
        "key.sign('sha1')",
        "scrypt(a, b)",
        "encapsulate(key)",
        "router.verify('sha1', file)",
        "import { ec } from 'some-engine'; new ec('secp256k1')",
        "const Algorithm = ['RS256']; const options = { algorithm: 'RS256' };",
    ] {
        assert_eq!(names(text), NONE, "{text}");
    }
}

#[test]
fn a_constant_counts_in_the_block_that_it_is_known_in() {
    let node = "const c = require('crypto');";
    for (text, expected) in [
        (
            "function a() { const n = 'md5'; c.createHash(n) } function b() { const n = 'sha1'; c.createHash(n) }",
            vec!["MD5", "SHA-1"],
        ),
        (
            "const n = 'md5'; function a(n) { c.createHash(n) }",
            vec!["Unknown (chosen at run time)"],
        ),
        (
            "const n = 'md5'; const a = (n) => c.createHash(n);",
            vec!["Unknown (chosen at run time)"],
        ),
        (
            "let n = 'md5'; if (x) n = 'sha1'; c.createHash(n)",
            vec!["Unknown (chosen at run time)"],
        ),
        (
            "const n = strong ? 'sha1' : 'md5'; c.createHash(n)",
            vec!["Unknown (chosen at run time)"],
        ),
        (
            "for (const n of ['md5', 'sha1']) { c.createHash(n) }",
            vec!["Unknown (chosen at run time)"],
        ),
    ] {
        assert_eq!(names(&format!("{node} {text}")), expected, "{text}");
    }
}

#[test]
fn the_functions_of_node_js_that_name_an_algorithm() {
    let node = "const crypto = require('crypto'); const K = crypto.constants;\n";
    for (text, expected) in [
        ("crypto.hash('md5', data)", "MD5"),
        ("crypto.createHmac('sha1', key)", "HMAC-SHA-1"),
        ("crypto.createMac('hmac', key, { digest: 'sha256' })", "HMAC-SHA-256"),
        ("crypto.createCipheriv('des-ede3-cbc', key, iv)", "3DES-CBC"),
        ("crypto.createDecipheriv('aes-256-gcm', key, iv)", "AES-256-GCM"),
        ("crypto.createSign('RSA-SHA1')", "RSA-PKCS1-1.5-SHA-1"),
        ("crypto.sign('RSA-SHA256', data, key)", "RSA-PKCS1-1.5-SHA-256"),
        ("crypto.sign('sha512', data, key)", "SHA-512"),
        (
            "crypto.sign('sha256', data, { key, padding: K.RSA_PKCS1_PSS_PADDING })",
            "RSA-PSS-SHA-256",
        ),
        ("crypto.sign(null, data, key)", "Unknown (chosen at run time)"),
        ("crypto.createECDH('secp256k1')", "ECDH-secp256k1"),
        ("crypto.getDiffieHellman('modp5')", "FFDH-1536"),
        ("crypto.createDiffieHellman(1024)", "FFDH-1024"),
        ("crypto.diffieHellman({ privateKey, publicKey })", "Unknown (chosen at run time)"),
        ("crypto.encapsulate(key)", "Unknown (chosen at run time)"),
        ("crypto.generateKeyPairSync('rsa', { modulusLength: 1024 })", "RSA-1024"),
        (
            "crypto.generateKeyPair('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha256' }, f)",
            "RSA-PSS-SHA-256-2048",
        ),
        ("crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' })", "EC-P-256"),
        ("crypto.generateKeyPairSync('dsa', { modulusLength: 1024 })", "DSA-1024"),
        ("crypto.generateKeyPairSync('ed25519')", "Ed25519"),
        ("crypto.generateKeyPairSync('x448')", "x448"),
        ("crypto.generateKeyPairSync('ml-kem-768')", "ML-KEM-768"),
        ("crypto.generateKeyPairSync('ml-dsa-65')", "ML-DSA-65"),
        ("crypto.generateKeyPairSync('slh-dsa-sha2-128s')", "SLH-DSA-SHA2-128s"),
        ("crypto.generateKeySync('aes', { length: 256 })", "AES-256"),
        ("crypto.publicEncrypt({ key: pem }, data)", "RSA-OAEP-SHA-1"),
        ("crypto.publicEncrypt({ key: pem, oaepHash: 'sha256' }, data)", "RSA-OAEP-SHA-256"),
        ("crypto.publicEncrypt({ key: pem, oaepHash: name }, data)", "RSA-OAEP"),
        (
            "crypto.privateDecrypt({ key: pem, padding: K.RSA_PKCS1_PADDING }, data)",
            "RSA-PKCS1-1.5",
        ),
        ("crypto.publicEncrypt(fs.readFileSync('a.pem'), data)", "RSA-OAEP-SHA-1"),
        ("crypto.publicEncrypt(key, data)", "RSA"),
        ("crypto.pbkdf2Sync(pw, salt, 1000, 32, 'sha512')", "PBKDF2-SHA-512"),
        ("crypto.hkdf('sha256', key, salt, info, 32, f)", "HKDF-SHA-256"),
        ("crypto.scrypt(pw, salt, 64, f)", "scrypt"),
        ("crypto.argon2Sync('argon2id', { message })", "Argon2id"),
    ] {
        assert_eq!(names(&format!("{node}{text}")), [expected], "{text}");
    }
}

#[test]
fn the_algorithm_objects_of_web_cryptography() {
    for (text, expected) in [
        ("crypto.subtle.digest('SHA-1', data)", vec!["SHA-1"]),
        ("window.crypto.subtle.digest({ name: 'SHA-256' }, data)", vec!["SHA-256"]),
        (
            "crypto.subtle.sign({ name: 'HMAC', hash: 'SHA-1' }, key, data)",
            vec!["HMAC-SHA-1"],
        ),
        (
            "crypto.subtle.importKey('raw', k, { name: 'HMAC', hash: { name: 'SHA-256' } }, false, ['sign'])",
            vec!["HMAC-SHA-256"],
        ),
        (
            "crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-384' }, key, sig, data)",
            vec!["ECDSA-SHA-384"],
        ),
        (
            "crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign'])",
            vec!["ECDSA-P-256"],
        ),
        // The hash is the one that the call names, and none without one.
        (
            "crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: e, hash: 'SHA-256' }, true, ['encrypt'])",
            vec!["RSA-OAEP-SHA-256-2048"],
        ),
        ("crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, data)", vec!["RSA-OAEP"]),
        (
            "crypto.subtle.importKey('spki', k, { name: 'RSA-OAEP', hash: 'SHA-1' }, false, ['encrypt'])",
            vec!["RSA-OAEP-SHA-1"],
        ),
        (
            "crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt'])",
            vec!["AES-256-GCM"],
        ),
        // The length is that of the counter, not of the key.
        (
            "crypto.subtle.encrypt({ name: 'AES-CTR', counter, length: 64 }, key, data)",
            vec!["AES-CTR"],
        ),
        (
            "const base = { name: 'AES-GCM' }; crypto.subtle.encrypt({ ...base, iv }, key, data)",
            vec!["AES-GCM"],
        ),
        (
            "const A = { sign: { name: 'HMAC', hash: 'SHA-512' } } as const; crypto.subtle.sign(A.sign, key, data)",
            vec!["HMAC-SHA-512"],
        ),
        (
            "const kdf: Pbkdf2Params = { name: 'PBKDF2', salt, iterations: 1000, hash: 'SHA-1' };\ncrypto.subtle.deriveKey(kdf, key, { name: 'AES-CBC', length: 128 }, true, ['encrypt'])",
            vec!["PBKDF2-SHA-1", "AES-128-CBC"],
        ),
        (
            "crypto.subtle.unwrapKey('pkcs8', data, key, 'AES-KW', 'ML-DSA-65', true, ['sign'])",
            vec!["AES-KW", "ML-DSA-65"],
        ),
        (
            "crypto.subtle.encapsulateKey('MLKEM1024-P384', key, 'AES-GCM', true, ['encrypt'])",
            vec!["MLKEM1024-P384", "AES-GCM"],
        ),
        ("crypto.subtle.encapsulateBits('ML-KEM-1024', key)", vec!["ML-KEM-1024"]),
        ("const { subtle } = globalThis.crypto; subtle.digest('SHA-1', x)", vec!["SHA-1"]),
        ("const s = (window.crypto || window.msCrypto).subtle; s.digest('SHA-1', x)", vec!["SHA-1"]),
        ("crypto.subtle.digest(name, data)", vec!["Unknown (chosen at run time)"]),
        ("crypto.subtle.sign({ name, hash }, key, data)", vec!["Unknown (chosen at run time)"]),
        ("this.tint.subtle.sign(name, data)", vec![]),
        ("crypto.subtle.exportKey('raw', key)", vec![]),
    ] {
        assert_eq!(names(text), expected, "{text}");
    }
}

#[test]
fn sodium_named_operations_across_bindings() {
    use super::silence_calls::includes;
    use super::tests::found;
    includes("s.c","void f(void){\ncrypto_aead_aegis256_encrypt(out,l,m,n,a,b,c,d,k);\ncrypto_scalarmult_ristretto255(out,n,p);\ncrypto_xof_turboshake128(out,n,m,l);\n}",&["Unknown (AEGIS-256)@2","Unknown (Ristretto255)@3","Unknown (TurboSHAKE128)@4"]);
    for (file,code) in [
        ("s.c", "void f(void){\ncrypto_auth(out,m,n,k);\ncrypto_shorthash(out,m,n,k);\ncrypto_kdf_derive_from_key(out,n,id,context,k);\n}"),
        ("s.php", "<?php\nsodium_crypto_auth($m,$k);\nsodium_crypto_shorthash($m,$k);\nsodium_crypto_kdf_derive_from_key($n,$id,$context,$k);"),
        ("s.js", "const sodium = require('libsodium-wrappers');\nsodium.crypto_auth(m,k);\nsodium.crypto_shorthash(m,k);\nsodium.crypto_kdf_derive_from_key(n,id,context,k);"),
    ]{
        includes(file, code, &["HMAC-SHA-512-256@2","SipHash-2-4@3","BLAKE2b@4"]);
    }
    assert!(found(
        "s.c",
        "void f(void) { crypto_auth_bytes(); crypto_shorthash_fake(out); }"
    )
    .is_empty());
    assert!(found("s.js", "other.crypto_auth(m,k);").is_empty());
}

#[test]
fn the_packages_that_programs_take_in() {
    for (text, expected) in [
        ("const CryptoJS = require('crypto-js'); CryptoJS.AES.encrypt(a, b)", "AES-CBC"),
        (
            "const C = require('crypto-js'); C.DES.encrypt(a, k, { mode: C.mode.ECB })",
            "DES-ECB",
        ),
        (
            "import C from 'crypto-js'; C.PBKDF2(p, s, { iterations: 10, hasher: C.algo.SHA256 })",
            "PBKDF2-SHA-256",
        ),
        ("import C from 'crypto-js'; C.PBKDF2(p, s, { iterations: 10 })", "PBKDF2"),
        ("const f = require('node-forge'); f.pki.rsa.generateKeyPair(1024)", "RSA-1024"),
        ("const { pki } = require('node-forge'); pki.rsa.generateKeyPair({ bits: 2048 })", "RSA-2048"),
        ("const rsa = require('node-forge').pki.rsa; rsa.generateKeyPair({ bits: 3072 }, f)", "RSA-3072"),
        ("forge.cipher.createCipher('3DES-CBC', key)", "3DES-CBC"),
        ("forge.pki.ed25519.sign({ message, privateKey })", "Ed25519"),
        ("var m = forge.hmac.create(); m.start('sha1', 'key')", "HMAC-SHA-1"),
        (
            "import forge from 'node-forge'; const f = (k, d) => k.encrypt(d, 'RSA-OAEP')",
            "RSA-OAEP",
        ),
        (
            "import forge from 'node-forge'; k.decrypt(d, 'RSA-OAEP', { md: forge.md.sha256.create() })",
            "RSA-OAEP-SHA-256",
        ),
        ("var m = forge.hmac.create(); other.start('sha1', 'key')", "HMAC"),
        ("import nacl from 'tweetnacl'; nacl.sign.detached(a, b)", "Ed25519"),
        ("import nacl from 'tweetnacl'; nacl.box(a, b, c, d)", "x25519"),
        ("import { box } from 'tweetnacl'; box.keyPair()", "x25519"),
        ("import s from 'libsodium-wrappers'; s.crypto_sign_detached(a, b)", "Ed25519"),
        ("sodium.crypto_generichash(32, a)", "BLAKE2"),
        ("import bcrypt from 'bcryptjs'; bcrypt.hashSync(p, 10)", "bcrypt"),
        ("import { compare } from 'bcrypt'; await compare(p, h)", "bcrypt"),
        ("import argon2 from 'argon2'; argon2.hash(p, { type: argon2.argon2i })", "Argon2i"),
        ("import argon2 from 'argon2'; argon2.hash(p)", "Argon2"),
        ("const EC = require('elliptic').ec; const ec = new EC('secp256k1')", "EC-secp256k1"),
        ("const elliptic = require('elliptic'); new elliptic.eddsa('ed25519')", "Ed25519"),
        ("new (require('elliptic').ec)('p256')", "EC-P-256"),
        ("import { sha256 as s } from '@noble/hashes/sha256'; s(data)", "SHA-256"),
        ("import { blake3 } from '@noble/hashes/blake3.js'; blake3.create({})", "BLAKE3"),
        (
            "import { hmac } from '@noble/hashes/hmac.js'; import { sha1 } from '@noble/hashes/legacy.js'; hmac(sha1, k, d)",
            "HMAC-SHA-1",
        ),
        (
            "import { pbkdf2 } from '@noble/hashes/pbkdf2.js'; import { sha256 } from '@noble/hashes/sha2.js'; pbkdf2(sha256, p, s, { c: 1, dkLen: 32 })",
            "PBKDF2-SHA-256",
        ),
        ("import { cbc } from '@noble/ciphers/aes.js'; cbc(key, iv)", "AES-CBC"),
        (
            "import { xchacha20poly1305 as x } from '@noble/ciphers/chacha.js'; import { managedNonce } from '@noble/ciphers/utils.js'; managedNonce(x)(key)",
            "XChaCha20-Poly1305",
        ),
        ("import { secp256k1 } from '@noble/curves/secp256k1.js'; secp256k1.sign(m, k)", "ECDSA-secp256k1"),
        ("import { p256 } from '@noble/curves/nist.js'; p256.getSharedSecret(a, b)", "ECDH-P-256"),
        ("import { x25519 } from '@noble/curves/ed25519.js'; x25519.getSharedSecret(a, b)", "x25519"),
        ("import * as ed from '@noble/ed25519'; await ed.signAsync(m, k)", "Ed25519"),
        ("import { schnorr } from '@noble/curves/secp256k1.js'; schnorr.sign(m, k)", "Unknown (Schnorr signature on secp256k1)"),
        ("import { sha512 } from 'js-sha512'; sha512(text)", "SHA-512"),
        ("import { sha256 } from 'js-sha256'; sha256.hmac('k', text)", "HMAC-SHA-256"),
        ("import NodeRSA from 'node-rsa'; new NodeRSA({ b: 1024 })", "RSA-1024"),
        (
            "import { KJUR } from 'jsrsasign'; new KJUR.crypto.Signature({ alg: 'SHA1withRSA' })",
            "RSA-PKCS1-1.5-SHA-1",
        ),
    ] {
        assert_eq!(names(text), [expected], "{text}");
    }
}

#[test]
fn a_module_that_only_has_the_name_crypto_is_not_the_one_of_node() {
    for text in [
        "const core_1 = require('@example/core'); core_1.crypto.verify(data, key, signature)",
        "const crypto_1 = require('../crypto'); const crypto = (0, crypto_1.createCrypto)(); crypto.sign(key, data)",
        "import * as crypto from './crypto'; crypto.verify(data, key, signature, name)",
        // Nor with the name of an algorithm in the call, or by a name that
        // Node.js has too: what the other module does stands in that module.
        "import * as crypto from './crypto'; crypto.verify('RSA-SHA256', data, key, signature)",
        "const crypto = require('./node-crypto'); crypto.createHash(name)",
        "const crypto = require('./my-crypto'); crypto.createHash('md5').update('x')",
        "const checksums = require('./checksums'); checksums.createHash('md5')",
        "import crypto from '../crypto'; crypto.createHash('md5')",
        "import crypto from 'crypto-extra'; crypto.createHash('md5')",
        "import { crypto } from './platform'; crypto.createHmac('md5', key)",
        "const { crypto } = require('./platform'); crypto.createHash('md5')",
        "const { createHash } = require('./checksums'); createHash('md5')",
        "const crypto = await import('./crypto'); crypto.createHash('md5')",
        "(await import('./crypto')).createHash('md5')",
        "require('./crypto').createHash('md5')",
        "const crypto = require('./shim'); crypto.subtle.digest('SHA-1', data)",
        "import { Crypto } from './crypto'; const crypto = new Crypto(); crypto.createHash('md5')",
        "import { getCrypto } from './crypto'; const crypto = getCrypto(); crypto.createHash('md5')",
        "import { getCrypto } from './crypto'; getCrypto().createHash('md5')",
        "define(['./crypto'], function (crypto) { return crypto.sign(data); })",
    ] {
        assert_eq!(names(text), NONE, "{text}");
    }
    // Packages with the functions of another one
    for (text, expected) in [
        ("const sodium = require('sodium-native'); sodium.crypto_sign_detached(s, m, k)", "Ed25519"),
        ("import { crypto_sign_detached as sign } from 'react-native-libsodium'; sign(m, k)", "Ed25519"),
        ("import { Crypto } from '@peculiar/webcrypto'; const crypto = new Crypto(); crypto.subtle.digest('SHA-1', d)", "SHA-1"),
        ("const crypto = require('isomorphic-webcrypto'); crypto.subtle.digest('SHA-1', d)", "SHA-1"),
        ("import { subtle } from 'uncrypto'; subtle.digest('SHA-1', d)", "SHA-1"),
    ] {
        assert_eq!(names(text), [expected], "{text}");
    }
    let known = "const crypto_1 = __importDefault(require('crypto')); crypto_1.default.verify(name, data, key, signature)";
    assert_eq!(names(known), ["Unknown (chosen at run time)"]);
}

#[test]
fn an_object_of_the_program_is_not_the_module_of_node() {
    for text in [
        "const crypto = { createHash: (n) => n }; crypto.createHash('md5')",
        "const crypto = { createHash(n) { return n } }; crypto.createHash('md5')",
        "const crypto = { createHash: function (n) { return n } }; crypto.createHash('md5')",
        "const own = { createHash: (n) => n }; const crypto = own; crypto.createHash('md5')",
        "const lib = { crypto: { createHash: (n) => n } }; lib.crypto.createHash('md5')",
        "const box = { publicEncrypt: (k, d) => d }; box.publicEncrypt(k, d)",
        "const crypto = { subtle: { digest: (n) => n } }; crypto.subtle.digest('SHA-1', d)",
        "class Mine { createHash(n) { return n } } const crypto = new Mine(); crypto.createHash('md5')",
        "function make() { return {} } const crypto = make(); crypto.createHash('md5')",
        "class A { constructor() { this.crypto = { createHash: (n) => n } } f() { this.crypto.createHash('md5') } }",
        // One of its own among those of the module
        "const real = require('crypto'); const crypto = { ...real, createHash: (n) => n }; crypto.createHash('md5')",
    ] {
        assert_eq!(names(text), NONE, "{text}");
    }
    // The module inside an object, and objects of which the file does not say
    // what they are.
    for text in [
        "const lib = { crypto: require('crypto') }; lib.crypto.createHash('md5')",
        "const lib = { hash: require('crypto').createHash }; lib.hash('md5')",
        "const real = require('crypto'); const crypto = { ...real }; crypto.createHash('md5')",
        "class A { constructor() { this.crypto = require('crypto') } f() { this.crypto.createHash('md5') } }",
        "class A { constructor() { this.c = null; this.c = require('crypto') } f() { this.c.createHash('md5') } }",
        "class A { constructor(host) { this.host = host } f() { this.host.createHash('md5') } }",
        "class A { f() { this.host.createHash('md5') } }",
        "function f(crypto) { crypto.createHash('md5') }",
        "const crypto = loadIt(); crypto.createHash('md5')",
        // A function of the file that can give the module back
        "function get() { try { return require('crypto') } catch { return null } } const c = get(); c.createHash('md5')",
        "const c = traced(require('crypto')); function traced(m) { return m } c.createHash('md5')",
    ] {
        assert_eq!(names(text), ["MD5"], "{text}");
    }
}

/// The forms in which compilers and bundlers write that a module is loaded.
#[test]
fn a_module_is_followed_through_the_forms_of_compilers_and_bundles() {
    let mut wrong = Vec::new();
    for text in [
        "({ 6982: e => { \"use strict\"; e.exports = require(\"crypto\") }, 1: (e, t, r) => { const c = r(6982); c.createHash('md5') } })",
        "({ 6982: function (e) { e.exports = require('crypto'); }, 7: function (e, t, n) { var o = n(6982); (0, o.createHash)('md5') } })",
        "({ 6982(e) { 'use strict'; e.exports = require('crypto') }, 8(e, t, r) { r(6982).createHash('md5') } })",
        "({ 113: (function (module) { module.exports = require('crypto'); }), 5: (function (a, b, n) { n(113).createHash('md5') }) })",
        "({ 'crypto': ((module) => { 'use strict'; module.exports = require('crypto'); }) }); var c = __webpack_require__('crypto'); c.createHash('md5')",
        "({ crypto: (module) => { module.exports = require('crypto'); } }); __webpack_require__('crypto').createHash('md5')",
        "var c = __webpack_require__('crypto'); var d = __webpack_require__.n(c); d().createHash('md5')",
        "var h = (e => typeof require < 'u' ? require : e)(function (e) {}); var c = h('crypto'); c.createHash('md5')",
        "var X = (e, t) => e, c = X(h('crypto'), 1); c.default.createHash('md5')",
        "var i = this && this.__importDefault || function (e) { return e }; const c = i(r('crypto')); c.default.createHash('md5')",
        "const c = __toESM(require('crypto'), 1); c.default.createHash('md5')",
        "var c = require('crypto'); var c__default = /*#__PURE__*/_interopDefaultLegacy(c); c__default['default'].createHash('md5')",
        "const _c = /*#__PURE__*/ _interop_require_default(require('crypto')); _c.default.createHash('md5')",
        "function _crypto() { const data = _interopRequireDefault(require('crypto')); _crypto = function () { return data; }; return data; } _crypto().default.createHash('md5')",
        "const load = () => require('crypto'); load().createHash('md5')",
        "const load = (): typeof import('crypto') => require('crypto'); load().createHash('md5')",
        "function load(): typeof import('crypto') { return require('crypto') } const c = load(); c.createHash('md5')",
        "const load = async () => import('node:crypto'); const c = await load(); c.createHash('md5')",
        "const c = process.getBuiltinModule('node:crypto'); c.createHash('md5')",
        "const c = nodeRequire('crypto'); c.createHash('md5')",
        "const c = window.crypto || require('crypto'); c.createHash('md5')",
        "const c = typeof window === 'undefined' ? require('crypto') : window.crypto; c.createHash('md5')",
        "const c = a ? b : d ? require('crypto') : e; c.createHash('md5')",
        "const c = has && require('crypto'); c.createHash('md5')",
        "let c = {}; try { c = require('crypto') } catch { } c.createHash('md5')",
        "function f() { let c = {}; c = require('crypto'); c.createHash('md5') }",
        "require('crypto')['createHash']; require('crypto')['default'].createHash('md5')",
    ] {
        if names(text) != ["MD5"] {
            wrong.push(format!("{text}: {:?}", names(text)));
        }
    }
    // Another module behind the same forms
    for text in [
        "({ 6982: e => { e.exports = require('./crypto') }, 1: (e, t, r) => { const crypto = r(6982); crypto.createHash('md5') } })",
        "const crypto = __importDefault(require('./crypto')); crypto.default.createHash('md5')",
        "const load = () => require('./crypto'); load().createHash('md5')",
        "const crypto = a ? require('./crypto') : require('./other'); crypto.createHash('md5')",
    ] {
        if !names(text).is_empty() {
            wrong.push(format!("{text}: {:?}", names(text)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_hash_that_is_chosen_at_run_time_is_said() {
    let open = HASH_IS_OPEN;
    let mut wrong = Vec::new();
    for (text, expected) in [
        (
            "import crypto from 'crypto'; crypto.createHmac(name, key)",
            format!("HMAC: {open}"),
        ),
        (
            "import crypto from 'crypto'; crypto.hkdfSync(name, key, 'salt', 'info', 32)",
            format!("HKDF: {open}"),
        ),
        (
            "import crypto from 'crypto'; crypto.pbkdf2Sync(p, 'salt', 100000, 32, name)",
            format!("PBKDF2: 100000 iterations, {open} [100000]"),
        ),
        (
            "import crypto from 'crypto'; crypto.pbkdf2(p, s, rounds, 32, name, f)",
            format!("PBKDF2: {open}"),
        ),
        (
            "function f(name = 'sha1') { require('crypto').createHmac(name, key) }",
            format!("HMAC: {open}"),
        ),
        (
            "crypto.subtle.sign({ name: 'HMAC', hash }, key, data)",
            format!("HMAC: {open}"),
        ),
        (
            "crypto.subtle.sign({ name: 'HMAC', hash: { name: hash } }, key, data)",
            format!("HMAC: {open}"),
        ),
        (
            "crypto.subtle.deriveBits({ name: 'PBKDF2', hash: h, salt, iterations: 6e5 }, k, 256)",
            format!("PBKDF2: 600000 iterations, {open} [600000]"),
        ),
        (
            "import { hmac } from '@noble/hashes/hmac.js'; hmac(h, key, message)",
            format!("HMAC: {open}"),
        ),
        (
            "import { hkdf } from '@noble/hashes/hkdf.js'; hkdf(h, key, salt, info, 32)",
            format!("HKDF: {open}"),
        ),
        (
            "import { pbkdf2 } from '@noble/hashes/pbkdf2.js'; pbkdf2(h, p, s, { c: 1000 })",
            format!("PBKDF2: 1000 iterations, {open} [1000]"),
        ),
        (
            "import C from 'crypto-js'; C.PBKDF2(p, s, { hasher: H, iterations: 1000 })",
            format!("PBKDF2: 1000 iterations, {open} [1000]"),
        ),
        // One that the file says, and calls that are given none
        (
            "import crypto from 'crypto'; crypto.createHmac('sha256', key)",
            "HMAC-SHA-256: -".to_string(),
        ),
        (
            "import crypto from 'crypto'; crypto.createHmac('own-hash', key)",
            "HMAC: -".to_string(),
        ),
        (
            "crypto.subtle.sign('HMAC', key, data)",
            "HMAC: -".to_string(),
        ),
        (
            "import C from 'crypto-js'; C.PBKDF2(p, s, { iterations: 1000 })",
            "PBKDF2: 1000 iterations [1000]".to_string(),
        ),
    ] {
        if work(text) != [expected.as_str()] {
            wrong.push(format!("{text}: {:?}, not {expected}", work(text)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let inv = scanned(
        &[("a.js", "require('crypto').createHmac(name, key)\n")],
        &ScanOptions::at(NOW),
    );
    let said = format!("{open}: call in source code; whether it ever runs is not known");
    let places = inv.assets().flat_map(|asset| &asset.occurrences);
    assert!(places
        .map(|place| place.context.as_deref())
        .any(|context| context == Some(said.as_str())));
}

/// It is a finding, as in every other language, and about its own places.
#[test]
fn a_hash_that_is_chosen_at_run_time_is_a_finding() {
    let open = |text: &str| -> Vec<String> {
        let inv = scanned(&[("a.js", text)], &ScanOptions::at(NOW));
        for asset in inv.assets() {
            crate::ingest::must_read_back(asset);
            let said = asset.properties.contains_key(HASH_AT_RUN_TIME);
            let beside = asset
                .occurrences
                .iter()
                .filter_map(|place| place.context.as_deref())
                .any(|context| context.contains(HASH_IS_OPEN));
            assert_eq!(said, beside, "{text}: {}", asset.name);
        }
        inv.findings
            .iter()
            .filter(|found| found.rule == "review/not-identified")
            .flat_map(|found| {
                assert_eq!(found.severity, Severity::Medium, "{text}");
                let of = format!("the hash function of {}. ", found.asset_name);
                assert!(found.message.contains(&of), "{}", found.message);
                let asset = inv.get(&found.asset).unwrap();
                asset
                    .occurrences
                    .iter()
                    .filter(|place| found.is_about(place))
                    .map(|place| format!("{}@{}", asset.name, place.line.unwrap_or(0)))
                    .collect::<Vec<_>>()
            })
            .collect()
    };
    for (text, expected) in [
        (
            "const crypto = require('node:crypto');\nmodule.exports = (name, d) => crypto.createHmac(name, d).update(d).digest();\n",
            vec!["HMAC@2"],
        ),
        (
            "const crypto = require('node:crypto');\nmodule.exports = (name, d) => crypto.hkdfSync(name, d, 'salt', 'info', 32);\n",
            vec!["HKDF@2"],
        ),
        (
            "const crypto = require('node:crypto');\nmodule.exports = (name, d) => crypto.pbkdf2Sync(d, 'salt', 600000, 32, name);\n",
            vec!["PBKDF2@2"],
        ),
        (
            "export const f = (k, h) => crypto.subtle.importKey('raw', k, { name: 'HMAC', hash: h }, false, ['sign']);\n",
            vec!["HMAC@1"],
        ),
        (
            "import { hkdf } from '@noble/hashes/hkdf.js';\nexport const f = (h, k, s) => hkdf(h, k, s, '', 32);\n",
            vec!["HKDF@2"],
        ),
        // Only the call that is given one, and not the one with a name that
        // is no hash function of a table.
        (
            "const c = require('crypto');\nc.createHmac(name, k);\nc.createHmac('own-hash', k);\nc.createHmac('sha256', k);\n",
            vec!["HMAC@2"],
        ),
        // A variable with one value is that value.
        (
            "const c = require('crypto');\nconst name = 'sha256';\nc.createHmac(name, k);\n",
            vec![],
        ),
        // What the library takes when it is given none is not chosen here.
        (
            "import C from 'crypto-js';\nC.PBKDF2(p, s, { iterations: 600000 });\ncrypto.subtle.sign('HMAC', key, data);\n",
            vec![],
        ),
        // A function of the program itself.
        (
            "const crypto = require('./own');\ncrypto.createHmac(name, k);\n",
            vec![],
        ),
    ] {
        assert_eq!(open(text), expected, "{text}");
    }
}

#[test]
fn packages_that_make_a_key_and_what_belongs_to_it() {
    let rsa = "RSA-PKCS1-1.5-";
    for (text, expected) in [
        (
            "import { KEYUTIL } from 'jsrsasign'; KEYUTIL.generateKeypair('RSA', 2048)",
            vec!["RSA-2048".to_string()],
        ),
        (
            "const rs = require('jsrsasign'); rs.KEYUTIL.generateKeypair('EC', 'secp256r1')",
            vec!["EC-P-256".to_string()],
        ),
        (
            "import * as openpgp from 'openpgp'; openpgp.generateKey({ type: 'rsa', rsaBits: 4096, userIDs })",
            vec!["RSA-4096".to_string()],
        ),
        // "Type of the key, defaults to ECC", "curve defaults to curve25519",
        // which is a key for signatures and one for encryption.
        (
            "import { generateKey } from 'openpgp'; generateKey({ userIDs, passphrase })",
            vec!["x25519".to_string(), "Ed25519".to_string()],
        ),
        (
            "import { generateKey } from 'openpgp/lightweight'; generateKey({ curve: 'nistP384', userIDs })",
            vec!["EC-P-384".to_string()],
        ),
        (
            "import { generateKey } from 'openpgp'; generateKey({ type, userIDs })",
            vec!["Unknown (chosen at run time)".to_string()],
        ),
        (
            "import { generateKey } from 'openpgp'; generateKey({ userIds, numBits })",
            vec!["Unknown (chosen at run time)".to_string()],
        ),
        // README of selfsigned: 'rsa' and 'sha1' are the defaults, and the
        // size of a key that the call does not state is not said.
        (
            "import selfsigned from 'selfsigned'; selfsigned.generate(attrs, { keySize: 2048, days: 30, algorithm: 'sha256' })",
            vec![format!("{rsa}SHA-256"), "RSA-2048".to_string()],
        ),
        (
            "const selfsigned = require('selfsigned'); selfsigned.generate(attrs)",
            vec![format!("{rsa}SHA-1"), "RSA".to_string()],
        ),
        (
            "import { generate } from 'selfsigned'; generate(null, { keyType: 'ec', curve: 'P-521', algorithm: 'sha512' })",
            vec!["ECDSA-SHA-512".to_string(), "EC-P-521".to_string()],
        ),
        (
            "import { generate } from 'selfsigned'; generate(null, options)",
            vec!["Unknown (chosen at run time)".to_string()],
        ),
        // README of ssh2
        (
            "const { utils: { generateKeyPair, generateKeyPairSync } } = require('ssh2'); generateKeyPairSync('ed25519'); generateKeyPairSync('ecdsa', { bits: 256, comment: 'x' }); generateKeyPair('rsa', { bits: 1024, cipher: 'aes256-cbc' }, done)",
            vec!["Ed25519".to_string(), "ECDSA-P-256".to_string(), "RSA-1024".to_string()],
        ),
        (
            "const { utils } = require('ssh2'); utils.generateKeyPairSync('rsa'); utils.generateKeyPairSync(kind, { bits: 2048 })",
            vec!["RSA".to_string(), "Unknown (chosen at run time)".to_string()],
        ),
        (
            "import s from 'libsodium-wrappers'; s.crypto_kem_enc(pk)",
            vec!["ML-KEM-768-X25519".to_string()],
        ),
        // Whose function of that name this is, the file does not say.
        ("mlkem.crypto_kem_enc(pk)", vec![]),
        ("import { generate, generateKey } from './own'; generate(a); generateKey({ type: 'rsa' })", vec![]),
    ] {
        assert_eq!(names(text), expected, "{text}");
    }
}

/// What the calls of a program say about their work.
fn work(text: &str) -> Vec<String> {
    let data = text.as_bytes();
    let mut code = Code::new(
        Language::JavaScript,
        data,
        split(Language::JavaScript, data),
    );
    code.look();
    code.finds
        .iter()
        .map(|find| {
            let rounds = find
                .rounds
                .map_or(String::new(), |rounds| format!(" [{rounds}]"));
            let open = find.hash_is_open.then_some(HASH_IS_OPEN);
            let notes: Vec<&str> = find.note.as_deref().into_iter().chain(open).collect();
            let note = if notes.is_empty() {
                "-".to_string()
            } else {
                notes.join(", ")
            };
            format!("{}: {note}{rounds}", find.spec.name())
        })
        .collect()
}

#[test]
fn rounds_and_costs_of_password_functions_are_said() {
    let mut wrong = Vec::new();
    for (text, expected) in [
        (
            "import { pbkdf2Sync } from 'crypto'; const ROUNDS = 100_000; pbkdf2Sync(p, s, ROUNDS, 32, 'sha512')",
            "PBKDF2-SHA-512: 100000 iterations [100000]",
        ),
        (
            "import crypto from 'crypto'; crypto.pbkdf2(p, s, 1, 32, 'sha1', f)",
            "PBKDF2-SHA-1: 1 iteration [1]",
        ),
        (
            "import crypto from 'crypto'; crypto.pbkdf2Sync(p, s, rounds, 32, 'sha1')",
            "PBKDF2-SHA-1: -",
        ),
        (
            "crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 6e5 }, k, 256)",
            "PBKDF2-SHA-256: 600000 iterations [600000]",
        ),
        (
            "const ITERATIONS = 2e5; crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-1', salt, iterations: ITERATIONS }, k, 256)",
            "PBKDF2-SHA-1: 200000 iterations [200000]",
        ),
        // The default changed from one release to the next, so it is not said.
        ("import C from 'crypto-js'; C.PBKDF2(p, s)", "PBKDF2: -"),
        (
            "import C from 'crypto-js'; C.PBKDF2(p, s, { keySize: 8, iterations: 1000 })",
            "PBKDF2: 1000 iterations [1000]",
        ),
        (
            "import f from 'node-forge'; f.pkcs5.pbkdf2(p, s, 5000, 16)",
            "PBKDF2: 5000 iterations [5000]",
        ),
        (
            "import { pbkdf2 } from '@noble/hashes/pbkdf2.js'; import { sha256 } from '@noble/hashes/sha2.js'; pbkdf2(sha256, p, s, { c: 2 ** 18 })",
            "PBKDF2-SHA-256: 262144 iterations [262144]",
        ),
        (
            "import crypto from 'crypto'; crypto.scryptSync(p, s, 32, { N: 1 << 14, r: 8, p: 1, maxmem: 64 * 1024 })",
            "scrypt: n 16384, r 8, p 1",
        ),
        ("import crypto from 'crypto'; crypto.scryptSync(p, s, 32)", "scrypt: -"),
        (
            "import crypto from 'crypto'; const N = 2 ** 15; crypto.scryptSync(p, s, 32, { N })",
            "scrypt: n 32768",
        ),
        ("import b from 'bcrypt'; const saltRounds = 12; b.hash(p, saltRounds)", "bcrypt: cost 12"),
        ("import b from 'bcryptjs'; b.genSaltSync(4)", "bcrypt: cost 4"),
        ("import b from 'bcryptjs'; b.hashSync(p, salt)", "bcrypt: -"),
        (
            "import a from 'argon2'; a.hash(p, { type: a.argon2id, memoryCost: 2 ** 16, timeCost: 3 })",
            "Argon2id: passes 3, KiB 65536",
        ),
    ] {
        if work(text) != [expected] {
            wrong.push(format!("{text}: {:?}, not {expected}", work(text)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // Every call of these tables is one that the reader names.
    for call in passwords::calls() {
        let read = packages::ROWS.iter().any(|row| row.0 == call);
        assert!(read || call.starts_with("noble-hashes."), "{call}");
    }
}

#[test]
fn few_rounds_are_a_finding_and_the_fewest_count() {
    let call = |rounds: u32| {
        format!("import c from 'crypto';\nc.pbkdf2Sync(p, s, {rounds}, 32, 'sha256');\n")
    };
    for (first, second, expected) in [
        (600_000, 500, 1),
        (500, 600_000, 1),
        (600_000, 1000, 1),
        (600_000, 10_000, 0),
    ] {
        let inv = scanned(
            &[("a.js", &call(first)), ("b.js", &call(second))],
            &ScanOptions::at(NOW),
        );
        let found: Vec<&str> = inv
            .findings
            .iter()
            .filter(|finding| finding.rule == "protection/low-iteration-count")
            .map(|finding| finding.message.as_str())
            .collect();
        assert_eq!(found.len(), expected, "{first} {second}");
        assert!(found
            .iter()
            .all(|text| text.contains(&format!("with {} iterations", first.min(second)))));
        for asset in inv.assets() {
            crate::ingest::must_read_back(asset);
        }
    }
}

#[test]
fn a_key_of_node_forge_signs_with_the_hash_that_it_is_given() {
    let forge = "import forge from 'node-forge'; const md = forge.md.sha1.create();";
    for (text, expected) in [
        ("privateKey.sign(md)", "RSA-PKCS1-1.5-SHA-1"),
        ("cert.sign(keys.privateKey, md)", "RSA-PKCS1-1.5-SHA-1"),
        ("privateKey.sign(md, pss)", "RSA-PSS-SHA-1"),
    ] {
        assert_eq!(
            names(&format!("{forge} {text}")),
            ["SHA-1", expected],
            "{text}"
        );
    }
    // Another key, another hash, and a file without the package.
    for text in [
        "key.sign(data)",
        "cipher.encrypt(data)",
        "key.encrypt(data, 'utf8')",
    ] {
        assert_eq!(names(&format!("{forge} {text}")), ["SHA-1"], "{text}");
    }
    assert_eq!(names("key.encrypt(data, 'RSA-OAEP')"), NONE);
}

/// Text between tags is for the people who read the page. What stands in
/// braces is code.
#[test]
fn text_in_elements_is_no_code() {
    for text in [
        "return <p>Call createHash('md5') to hash.</p>;",
        "return (\n<>\n  createHash('md5')\n  <b>createHash('md5')</b> createHash('md5')\n</>);",
        "const a = <Code title=\"createHash('md5')\" x={1}>it's createHash('md5')</Code>;",
        "const a = ok ? <b>createHash('md5')</b> : <i>createHash('md5')</i>;",
        "const a = <p>{\"createHash('md5')\"} createHash('md5') {/* createHash('md5') */}</p>;",
        "const a = <ul>{x.map((y) => <li key={y}>createHash('md5') {y}</li>)} createHash('md5')</ul>;",
        "const a = <p>{`${b ? <i>createHash('md5')</i> : ''}`} createHash('md5')</p>;",
        "export default <pre>{'{'} createHash('md5') {'}'}</pre>;",
        "const a = <a.b><c /> createHash('md5')</a.b>;",
    ] {
        assert_eq!(names(text), NONE, "{text}");
    }
    for text in [
        "return <p>Hash: {createHash('md5')} of it.</p>;",
        "return <Button onClick={() => createHash('md5')} />;",
        "return <Button onClick={() => createHash('md5')}>createHash('sha1')</Button>;",
        "const a = <p>text</p>; createHash('md5');",
        "const a = <p>{b}</p>, c = createHash('md5');",
        "const a = <ul>{x.map((y) => <li>{createHash('md5')}</li>)}</ul>;",
        "const f = <T,>(a: T) => createHash('md5');",
        "const f = <T extends string>(a: T) => createHash('md5');",
        "const a = <any>createHash('md5');",
        "if (a < b && c > d) createHash('md5');",
        "const a = useState<string>(); createHash('md5');",
        "const a = <Seal a=\"1\" b />; createHash('md5');",
        "const a = <p>1 &lt; 2 }</p>; createHash('md5');",
    ] {
        assert_eq!(names(text), ["MD5"], "{text}");
    }
    // The lines are counted over what is left out.
    assert_eq!(
        js("a = <p>\n\n{\ncreateHash('md5')}\n</p>\ncreateHash('sha1')"),
        ["MD5@4", "SHA-1@6"]
    );
}

#[test]
fn a_page_of_vue_or_svelte_is_read_in_its_scripts() {
    let page = "<script setup lang=\"ts\" generic=\"T extends A<B>\">\nimport { createHash } from 'crypto'\n\
         createHash('md5')\n</script>\n<!-- <script>createHash('sha384')</script> -->\n\
         <template><p>createHash('sha1')</p><script-tag>createHash('sha1')</script-tag></template>\n\
         <SCRIPT>\ncreateHash('sha256')\n</SCRIPT>\n<style>a { }</style>";
    let inv = scanned(
        &[("a.vue", page), ("b.svelte", page)],
        &ScanOptions::at(NOW),
    );
    let mut found: Vec<String> = inv
        .assets()
        .flat_map(|asset| {
            asset.occurrences.iter().map(|place| {
                format!(
                    "{} {}@{}",
                    asset.name,
                    place.location,
                    place.line.unwrap_or(0)
                )
            })
        })
        .collect();
    found.sort();
    assert_eq!(
        found,
        [
            "MD5 a.vue@3",
            "MD5 b.svelte@3",
            "SHA-256 a.vue@8",
            "SHA-256 b.svelte@8"
        ]
    );
    // A page with nothing but its template, and one that ends in a script.
    assert!(markup::scripts_of(b"<p>createHash('md5')</p>")
        .iter()
        .all(|c| *c == b' '));
    let cut = markup::scripts_of(b"<p>a</p><script>createHash('md5')");
    assert!(cut.ends_with(b">createHash('md5')") || cut.ends_with(b" createHash('md5')"));
    for page in [
        &b"<"[..],
        b"<script",
        b"<script>",
        b"<script a='",
        b"<!--",
        b"<script></script",
        b"",
    ] {
        assert_eq!(markup::scripts_of(page).len(), page.len());
    }
}

/// `const x1 = { ...x0, ...x0, ... }`, the same with `x1` and so on.
fn taken_in_many_times(first: &str, open: &str, close: &str, call: &str) -> String {
    let mut text =
        format!("import * as c from 'crypto'; import j from 'jsonwebtoken'; const x0 = {first};\n");
    for level in 1..=5 {
        let before = format!("...x{},", level - 1).repeat(300);
        text.push_str(&format!("const x{level} = {open}{before}{close};\n"));
    }
    text + call
}

#[test]
fn broken_and_hostile_programs_end_and_give_no_name() {
    for text in [
        "import {",
        "import { a",
        "import { a } from",
        "const {",
        "const { a: ",
        "const a =",
        "a =>",
        "=> a",
        "(a, b) =>",
        "import a from 'crypto'; a.",
        "a.createHash(",
        "<p",
        "<p>",
        "<p>{",
        "return <p>{a",
        "crypto.subtle.sign({",
        "crypto.subtle.sign({ name:",
        "new",
        "(0, a",
        "const a = a; a.createHash(a)",
        "const a = b, b = a; crypto.createHash(a)",
        "const a = { ...a }; crypto.subtle.sign(a, k, d)",
        "`${<p>`",
        "a.b =",
        "a[",
        "a[] =",
        "['b'] =",
        "= 1; ??= 2; a ??=",
        "delete",
        "delete a.",
        "Object.assign(",
        "Object.assign()",
        "import c from 'crypto'; c.createSign(",
        "import c from 'crypto'; const s = c.createSign(",
        "import c from 'crypto'; const s = c.createSign(a); s.sign(",
        "import c from 'crypto'; c.sign(null, d, { key",
        "import c from 'crypto'; const { privateKey } = c.sign(null, d, privateKey)",
        "import c from 'crypto'; const k = k.privateKey; c.sign(null, d, k)",
    ] {
        let found = names(text);
        assert!(
            found.iter().all(|name| name.starts_with("Unknown (chosen")),
            "{text}: {found:?}"
        );
    }
    let begun = crate::worktime::used();
    for text in [
        "a=>".repeat(300_000),
        "<a>{".repeat(200_000),
        "return <a ".repeat(100_000),
        "const a={...a,".repeat(60_000),
        "a.b(c).".repeat(150_000),
        "import {a} from 'crypto';".repeat(40_000),
        "const n=n,".repeat(100_000),
        format!("{}crypto.createHash(a)", "const a = a;".repeat(20_000)),
        format!(
            "import * as crypto from 'crypto';{}",
            "crypto.createHash(n);".repeat(50_000)
        ),
        "<a><a><a>{x}</a>".repeat(60_000),
        "function f(a,b,c){".repeat(50_000),
        "(".repeat(500_000),
        "delete ".repeat(300_000),
        "a.b=".repeat(300_000),
        "a.assign(a,".repeat(100_000),
        format!(
            "import * as c from 'crypto'; const a = {{}};{}c.publicEncrypt(a, d)",
            "a.b = 1;".repeat(150_000)
        ),
        format!(
            "import * as c from 'crypto'; {}",
            "const s = c.createSign('sha256');".repeat(40_000)
        ),
        // What a call stands on, asked again and again
        format!(
            "const o = {{ a: {} }};{}",
            "f + ".repeat(20_000),
            "o.a();".repeat(150_000)
        ),
        format!(
            "const o = f({});{}",
            "a, ".repeat(20_000),
            "o.b();".repeat(150_000)
        ),
        format!("const a = f();{}", "a.b(); const a = a();".repeat(60_000)),
        format!("{}a.b.c();", "const a = { b: a };".repeat(60_000)),
        "this.a = this.a; this.a.b();".repeat(50_000),
        format!("c = {}require('crypto')", "a || b ? ".repeat(100_000)),
        "e => { e.exports = require('crypto') }, 1: r(1), ".repeat(40_000),
        "1: e => { e.exports = require('crypto') }, a = r(1), a.b(), ".repeat(30_000),
        "function a() { return a() } a().b();".repeat(40_000),
        "const a = () => a(); a().b();".repeat(50_000),
        // Constants that take each other in, each many times.
        taken_in_many_times("{ key: k }", "{", "}", "c.publicEncrypt(x5, d)"),
        taken_in_many_times("['RS256']", "[", "]", "j.verify(t, k, { algorithms: x5 })"),
    ] {
        let _ = js(&text);
    }
    let took = crate::worktime::used() - begun;
    assert!(took.as_secs() < 60, "{took:?}");
}

#[test]
fn a_weak_call_is_judged_and_no_secret_is_shown() {
    let inv = scanned(
        &[(
            "a.ts",
            "import crypto from 'crypto';\nconst key = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';\n\
             crypto.createCipheriv('des-cbc', key, 'BBBBBBBB');\n\
             crypto.createHmac('md5', 'CCCCCCCCCCCCCCCC');\n",
        )],
        &ScanOptions::at(NOW),
    );
    assert!(inv
        .findings
        .iter()
        .any(|finding| finding.asset_name == "DES-CBC" && finding.severity >= Severity::High));
    let all = format!("{:?}", inv.assets().collect::<Vec<_>>());
    for secret in ["AAAA", "BBBB", "CCCC"] {
        assert!(!all.contains(secret), "{secret}");
    }
    for asset in inv.assets() {
        crate::ingest::must_read_back(asset);
    }
}

/// What the calls of a program with the module `crypto` say, without the
/// key that it makes for them.
fn node(text: &str) -> Vec<String> {
    let mut found = names(&format!("const c = require('crypto'); {text}"));
    found.sort();
    found
}

#[test]
fn a_key_that_the_file_makes_says_what_signs() {
    const PSS: &str = "padding: c.constants.RSA_PKCS1_PSS_PADDING";
    let ec = "const { privateKey } = c.generateKeyPairSync('ec', { namedCurve: 'P-256' });";
    for (text, expected) in [
        // Node.js signs with the key that it gets: neither the padding nor
        // "RSA-SHA256" makes RSA of a key on an elliptic curve.
        (format!("{ec} c.sign('sha256', d, privateKey)"), vec!["EC-P-256", "ECDSA-P-256-SHA-256"]),
        (format!("{ec} c.sign('RSA-SHA256', d, privateKey)"), vec!["EC-P-256", "ECDSA-P-256-SHA-256"]),
        (format!("{ec} c.sign('sha256', d, {{ key: privateKey, {PSS} }})"), vec!["EC-P-256", "ECDSA-P-256-SHA-256"]),
        (format!("{ec} c.sign(null, d, privateKey)"), vec!["EC-P-256", "ECDSA-P-256"]),
        (format!("{ec} c.createSign('RSA-SHA256').update(d).sign(privateKey)"), vec!["EC-P-256", "ECDSA-P-256-SHA-256"]),
        (format!("{ec} const s = c.createSign('RSA-SHA256'); s.update(d); s.sign({{ key: privateKey, {PSS} }})"), vec!["EC-P-256", "ECDSA-P-256-SHA-256"]),
        (
            "const pair = c.generateKeyPairSync('rsa', { modulusLength: 2048 }); c.sign('sha256', d, pair.privateKey)".to_string(),
            vec!["RSA-2048", "RSA-PKCS1-1.5-SHA-256-2048"],
        ),
        (
            format!("const pair = c.generateKeyPairSync('rsa', {{ modulusLength: 2048 }}); c.verify('sha256', d, {{ key: pair.publicKey, {PSS} }}, s)"),
            vec!["RSA-2048", "RSA-PSS-SHA-256-2048"],
        ),
        (
            "const pair = c.generateKeyPairSync('rsa-pss', { modulusLength: 2048, hashAlgorithm: 'sha384' });\nc.sign(null, d, pair.privateKey)".to_string(),
            vec!["RSA-PSS-SHA-384-2048", "RSA-PSS-SHA-384-2048"],
        ),
        (
            "const { publicKey: p, privateKey: k } = c.generateKeyPairSync('ed25519');\nc.sign(null, d, k);\nc.verify(null, d, p, s)".to_string(),
            vec!["Ed25519", "Ed25519", "Ed25519"],
        ),
        (
            "const pair = c.generateKeyPairSync('ml-dsa-65');\nc.sign(null, d, pair.privateKey)".to_string(),
            vec!["ML-DSA-65", "ML-DSA-65"],
        ),
        (
            "const pair = c.generateKeyPairSync('ml-kem-768');\nc.encapsulate(pair.publicKey)".to_string(),
            vec!["ML-KEM-768", "ML-KEM-768"],
        ),
        (
            "const pair = c.generateKeyPairSync('x25519');\nc.diffieHellman({ privateKey: pair.privateKey, publicKey: theirs })".to_string(),
            vec!["x25519", "x25519"],
        ),
        (
            "const pair = c.generateKeyPairSync('ec', { namedCurve: 'P-384' }); c.diffieHellman({ privateKey: pair.privateKey, publicKey: theirs })".to_string(),
            vec!["EC-P-384", "ECDH-P-384"],
        ),
        // A key from somewhere else, a name that takes another value, and a
        // pair of another function
        ("c.sign('sha256', d, privateKey)".to_string(), vec!["SHA-256"]),
        ("c.createSign('RSA-SHA256').update(d).sign(key)".to_string(), vec!["RSA-PKCS1-1.5-SHA-256"]),
        (format!("c.createSign('RSA-SHA256').update(d).sign({{ key, {PSS} }})"), vec!["RSA-PSS-SHA-256"]),
        ("c.createSign('RSA-SHA256').update(d).sign({ key, padding })".to_string(), vec!["RSA-SHA-256"]),
        ("c.createSign('SHA256').update(d).sign({ key, padding })".to_string(), vec!["SHA-256"]),
        ("const { privateKey } = old || c.generateKeyPairSync('ec', { namedCurve: 'P-256' }); c.sign('sha256', d, privateKey)".to_string(), vec!["EC-P-256", "SHA-256"]),
        (format!("{ec} const key = privateKey; c.sign('sha256', d, key)"), vec!["EC-P-256", "ECDSA-P-256-SHA-256"]),
        (
            "const pair = c.generateKeyPairSync('ec', { namedCurve: 'P-256' }); const key = pair.privateKey; c.sign('sha256', d, { key })".to_string(),
            vec!["EC-P-256", "ECDSA-P-256-SHA-256"],
        ),
        (
            "const pair = c.generateKeyPairSync('ec', { namedCurve: 'P-256' }); const { privateKey: k } = pair; c.sign('sha256', d, k)".to_string(),
            vec!["EC-P-256", "ECDSA-P-256-SHA-256"],
        ),
        (
            "const pair = c.generateKeyPairSync('ec', { namedCurve: 'P-256' }); pair.privateKey = load(); c.sign('sha256', d, pair.privateKey)".to_string(),
            vec!["EC-P-256", "SHA-256"],
        ),
        (
            "const pair = c.generateKeyPairSync('rsa', { modulusLength: 3072 }); c.publicEncrypt(pair.publicKey, d); c.privateDecrypt({ key: pair.privateKey, oaepHash: 'sha256' }, e)".to_string(),
            vec!["RSA-3072", "RSA-OAEP-SHA-1-3072", "RSA-OAEP-SHA-256-3072"],
        ),
        ("c.createSign(name).sign(key)".to_string(), vec!["Unknown (chosen at run time)"]),
        (
            "let { privateKey } = c.generateKeyPairSync('ed25519'); privateKey = load(); c.sign('sha256', d, privateKey)".to_string(),
            vec!["Ed25519", "SHA-256"],
        ),
        ("const { privateKey } = make('ec'); c.sign('sha256', d, privateKey)".to_string(), vec!["SHA-256"]),
        ("c.diffieHellman({ privateKey, publicKey })".to_string(), vec!["Unknown (chosen at run time)"]),
    ] {
        assert_eq!(node(&text), expected, "{text}");
    }
}

#[test]
fn a_default_counts_only_where_the_file_shows_every_setting() {
    for (text, expected) in [
        ("const o = { key: k }; c.publicEncrypt(o, d)", "RSA-OAEP-SHA-1"),
        // Another value further down, or members from another file
        ("const o = { key: k }; if (old) o.padding = c.constants.RSA_PKCS1_PADDING; c.publicEncrypt(o, d)", "RSA"),
        ("c.publicEncrypt({ key: k, padding: c.constants.RSA_NO_PADDING }, d)", "RSA-NoPadding"),
        ("c.publicEncrypt({\n  key: k,\n  padding: c.constants.RSA_NO_PADDING,\n}, d)", "RSA-NoPadding"),
        ("c.privateDecrypt({ key: k, padding: 3 }, d)", "RSA-NoPadding"),
        ("const p = c.constants.RSA_NO_PADDING; c.privateEncrypt({ key: k, padding: p }, d)", "RSA-NoPadding"),
        ("let p = c.constants.RSA_NO_PADDING; if (x) p = c.constants.RSA_PKCS1_PADDING; c.publicEncrypt({ key: k, padding: p }, d)", "RSA"),
        ("c.publicEncrypt({ key: k, padding: c.constants.RSA_NO_PADDING, padding: c.constants.RSA_PKCS1_PADDING }, d)", "RSA-PKCS1-1.5"),
        ("c.publicEncrypt({ key: k, /* padding: c.constants.RSA_NO_PADDING */ padding: p }, d)", "RSA"),
        ("const o = { key: k }; o['padding'] = 1; c.publicEncrypt(o, d)", "RSA"),
        ("const o = { key: k }; o[name] = value; c.publicEncrypt(o, d)", "RSA"),
        ("const o = { key: k }; o.padding ??= 1; c.publicEncrypt(o, d)", "RSA"),
        ("const o = { key: k }; _.extend(o, more); c.publicEncrypt(o, d)", "RSA"),
        // What a function of the file gives back can have settings.
        ("c.publicEncrypt(settings(k), d)", "RSA"),
        ("c.publicEncrypt(process.env.KEY, d)", "RSA-OAEP-SHA-1"),
        ("c.publicEncrypt(fs.readFileSync('key.pem'), d)", "RSA-OAEP-SHA-1"),
        ("let bits = 1024; bits *= 2; c.generateKeyPairSync('rsa', { modulusLength: bits })", "RSA"),
        ("let name = 'sha1'; name ||= other; c.createHash(name)", "Unknown (chosen at run time)"),
        ("let name = 'sha1'; if (name == 'md5') stop(); c.createHash(name)", "SHA-1"),
        ("const o = { key: k }; Object.assign(o, more); c.publicEncrypt(o, d)", "RSA"),
        ("const o = { key: k, padding: c.constants.RSA_PKCS1_PADDING }; delete o.padding; c.publicEncrypt(o, d)", "RSA"),
        ("const { more } = require('./more.js'); c.publicEncrypt({ ...more, key: k }, d)", "RSA"),
        ("c.publicEncrypt({ [name]: value, key: k }, d)", "RSA"),
        ("const o = { key: k, padding: c.constants.RSA_PKCS1_OAEP_PADDING }; o.oaepHash = pick(); c.publicEncrypt(o, d)", "RSA-OAEP"),
        // The object of another function
        ("function a() { const o = {}; o.padding = 1; } function b() { const o = { key: k }; c.publicEncrypt(o, d) }", "RSA-OAEP-SHA-1"),
        // The numbers of the constants
        ("c.publicEncrypt({ key: k, padding: 1 }, d)", "RSA-PKCS1-1.5"),
        ("c.publicEncrypt({ key: k, padding: 4, oaepHash: 'sha512' }, d)", "RSA-OAEP-SHA-512"),
        ("c.publicEncrypt({ key: k, padding: 3 }, d)", "RSA-NoPadding"),
        ("c.sign('sha256', d, { key: k, padding: 6 })", "RSA-PSS-SHA-256"),
        ("const jwt = require('jsonwebtoken'); jwt.sign(p, k, { expiresIn: 1 })", "HMAC-SHA-256"),
        ("const jwt = require('jsonwebtoken'); jwt.sign(p, k, { expiresIn: 1, ...more })", "Unknown (chosen at run time)"),
        ("const jwt = require('jsonwebtoken'); const o = {}; o.algorithm = pick(); jwt.sign(p, k, o)", "Unknown (chosen at run time)"),
        ("const J = require('crypto-js'); J.AES.encrypt(t, k, { iv })", "AES-CBC"),
        ("const J = require('crypto-js'); const o = { iv }; J.AES.encrypt(t, k, o)", "AES-CBC"),
        ("const J = require('crypto-js'); J.AES.encrypt(t, k, { iv, mode })", "AES"),
        ("const J = require('crypto-js'); J.AES.encrypt(t, k, { iv, ...more })", "AES"),
        ("const J = require('crypto-js'); J.AES.encrypt(t, k, options)", "AES"),
    ] {
        assert_eq!(node(text), [expected], "{text}");
    }
    for (text, expected) in [
        (
            "import { generateKey } from 'openpgp'; generateKey({ userIDs, ...more })",
            vec!["Unknown (chosen at run time)"],
        ),
        (
            "import { generateKey } from 'openpgp'; generateKey({ type: 'ecc', ...more })",
            vec!["EC"],
        ),
        (
            "import { generate } from 'selfsigned'; generate(a, { keyType: 'rsa', ...more })",
            vec!["RSA-PKCS1-1.5", "RSA"],
        ),
    ] {
        assert_eq!(names(text), expected, "{text}");
    }
}
