use aes::Aes128;
use cbc::cipher::{BlockEncryptMut, KeyIvInit};
use hmac::Hmac;
use sha1::{Digest, Sha1};

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type HmacMd5 = Hmac<md5::Md5>;

pub fn old(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let digest = <Sha1 as Digest>::digest(data); // expect: SHA-1
    let other = md5::Md5::digest(data); // expect: MD5
    let mac = HmacMd5::new_from_slice(key); // expect: HMAC-MD5
    let sealed = Aes128CbcEnc::new(key.into(), iv.into()); // expect: AES-128-CBC
    let mut hasher = sha1::Sha1::default(); // expect: SHA-1
    hasher.update(b"Sha1::new()");
    vec![digest.len() as u8, other.len() as u8]
}

#[cfg(test)]
mod tests {
    #[test]
    fn sha1_is_not_called_here() {
        assert_eq!("Md5::new()", stringify!(Md5::new()));
    }
}
