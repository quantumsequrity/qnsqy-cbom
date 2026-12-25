//! `Md5::new()` in a comment of the module.
use aes_gcm::{Aes256Gcm, KeyInit};
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;
use sha2::Sha256;

const DESCRIPTION: &str = "Sha1::new() in a text";

/* Sha1::digest(data) /* nested */ still a comment */
fn weak(data: &[u8]) -> Vec<u8> {
    let mut hash = Md5::new(); // expect: MD5
    hash.update(data);
    hash.finalize().to_vec()
}

fn both(data: &[u8]) -> Vec<u8> {
    let old = Sha1::digest(data); // expect: SHA-1
    let new = Sha256::digest(old); // expect: SHA-256
    new.to_vec()
}

fn tag(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).unwrap(); // expect: HMAC-SHA-1
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(key.into()) // expect: AES-256-GCM
}

fn traps<'a>(text: &'a str) -> char {
    let raw = r#"Md5::new() "quoted" "#;
    let _ = (raw, DESCRIPTION, text);
    let table = AesTable::new();
    let _ = table;
    '"'
}

struct AesTable;

impl AesTable {
    fn new() -> Self {
        Self
    }
}
