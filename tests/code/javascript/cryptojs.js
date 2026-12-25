import CryptoJS from "crypto-js";
// CryptoJS.RIPEMD160("x") in a comment
export function work(text, password, key, iv, kind) {
  const digest = CryptoJS.SHA256(text).toString(); // expect: SHA-256
  const mac = CryptoJS.HmacMD5(text, key); // expect: HMAC-MD5
  const made = CryptoJS.PBKDF2(password, key, { keySize: 256 / 32, iterations: 1000, hasher: CryptoJS.algo.SHA1 }); // expect: PBKDF2-SHA-1
  const one = CryptoJS.AES.encrypt(text, made, { iv: iv }); // expect: AES-CBC
  const two = CryptoJS.DES.encrypt(text, key, { mode: CryptoJS.mode.ECB, padding: CryptoJS.pad.Pkcs7 }); // expect: DES-ECB
  const three = CryptoJS.TripleDES.decrypt(text, key, { mode: CryptoJS.mode.CFB, iv }); // expect: 3DES-CFB
  const four = CryptoJS.RC4.encrypt(text, "made up"); // expect: RC4
  const note = "CryptoJS.MD5('x')";
  return [digest, mac, one, two, three, four, note];
}
