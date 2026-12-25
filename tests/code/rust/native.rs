//! The functions of a library for C, called through its bindings.
use openssl_sys as ffi;

pub unsafe fn start(schedule: *mut ffi::BF_KEY, block: *const u8, out: *mut u8) {
    ffi::BF_set_key(schedule, 16, block); // expect: Blowfish
    ffi::DES_ecb_encrypt(block, out, core::ptr::null_mut(), 1); // expect: DES-ECB
}
