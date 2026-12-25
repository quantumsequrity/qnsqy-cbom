//! The functions of OpenSSL and ring from Rust.
use ring::digest;
use rsa::RsaPrivateKey;

fn with_ring(data: &[u8]) {
    let _ = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data); // expect: SHA-1
    let _ = digest::digest(&digest::SHA256, data); // expect: SHA-256
}

fn with_openssl(ctx: *mut ffi::MD5_CTX) {
    unsafe {
        ffi::MD5_Init(ctx); // expect: MD5
        let _ = ffi::EVP_des_ede3_cbc(); // expect: 3DES-CBC
    }
}

fn key(rng: &mut Rng) {
    let _ = RsaPrivateKey::new(rng, 1024); // expect: RSA-1024
}
