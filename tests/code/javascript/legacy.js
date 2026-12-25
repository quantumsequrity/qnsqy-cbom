'use strict';
const crypto = require('crypto');
const { createHash } = require('node:crypto');
const CryptoJS = require('crypto-js');

const ALGORITHM = 'des-ede3-cbc';
const description = `createHash('md5') in a template`;
const aes_table = [1, 2, 3];

// crypto.createHash('md5')
/* crypto.createCipheriv('rc4', key, '') */
function hashes(data, name) {
  const a = crypto.createHash('md5').update(data).digest('hex'); // expect: MD5
  const b = createHash('sha1').update(data).digest('hex'); // expect: SHA-1
  const c = crypto.createHash(name); // expect: Unknown (chosen at run time)
  return `${a} ${crypto.createHash('sha256').update(b).digest('hex')}`; // expect: SHA-256
}

function ciphers(key, iv) {
  const old = crypto.createCipheriv(ALGORITHM, key, iv); // expect: 3DES-CBC
  const worse = crypto.createDecipheriv("des-ecb", key, null); // expect: DES-ECB
  return [old, worse];
}

function tags(key, data) {
  crypto.createHmac('sha1', key); // expect: HMAC-SHA-1
  crypto.createSign('RSA-SHA1'); // expect: RSA-PKCS1-1.5-SHA-1
  return crypto.pbkdf2Sync(key, 'salt', 1000, 32, 'sha512'); // expect: PBKDF2-SHA-512
}

function browser(text, key) {
  CryptoJS.MD5(text); // expect: MD5
  CryptoJS.AES.encrypt(text, key, { mode: CryptoJS.mode.ECB }); // expect: AES-ECB
  CryptoJS.TripleDES.encrypt(text, key); // expect: 3DES-CBC
  return window.crypto.subtle.digest('SHA-1', text); // expect: SHA-1
}

function keys() {
  crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }); // expect: RSA-1024
}

function traps(log, self) {
  const pattern = /createHash\('md5'\)/g;
  log("crypto.createHash('md5')", 'it\'s', pattern);
  self.md5('x');
  const ratio = 4 / 2; // createHash('md5') / 2
  return { md5: 1, sha1: 'des', ratio };
}
