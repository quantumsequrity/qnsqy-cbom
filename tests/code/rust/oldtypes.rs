//! The old ciphers and hashes of the RustCrypto project.
use blowfish::Blowfish;
use cast5::Cast5;
use cbc::cipher::{KeyInit, KeyIvInit};
use des::{Des, TdesEde2, TdesEde3};
use idea::Idea;
use md2::Md2;
use md4::{Digest, Md4};
use rc2::Rc2;
use rc4::Rc4;
use ripemd::{Ripemd128, Ripemd160};

type DesCbc = cbc::Encryptor<Des>;

pub fn old(key: &[u8], iv: &[u8], text: &[u8]) {
    let _ = TdesEde3::new_from_slice(key); // expect: 3DES
    let _ = TdesEde2::new_from_slice(&key[..16]); // expect: 3DES
    let _ = DesCbc::new_from_slices(&key[..8], iv); // expect: DES-CBC
    let _ = Rc4::new_from_slice(key); // expect: RC4
    let _ = Rc2::new_from_slice(key); // expect: RC2
    let _: Blowfish = Blowfish::new_from_slice(key).unwrap(); // expect: Blowfish
    let _ = Cast5::new_from_slice(key); // expect: CAST5
    let _ = Idea::new_from_slice(key); // expect: IDEA
    let _ = Md2::digest(text); // expect: MD2
    let _ = Md4::digest(text); // expect: MD4
    let _ = Ripemd128::digest(text); // expect: RIPEMD-128
    let mut sum = Ripemd160::new(); // expect: RIPEMD-160
    sum.update(text);
}
