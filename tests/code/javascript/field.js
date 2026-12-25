import { createHash, createCipheriv as seal } from 'crypto';
import md5 from 'md5';

const algorithms = { weak: 'md5', strong: 'sha256' };
let current = 'aes-128-ecb';

export class Tokens {
  static hash(value) {
    return createHash("sha1") // expect: SHA-1
      .update(value + 'a/b')
      .digest("hex");
  }
  seal(key) {
    return seal(current, key, ''); // expect: AES-128-ECB
  }
  pick(kind) {
    return createHash(algorithms[kind]); // expect: Unknown (chosen at run time)
  }
  short(value) {
    return md5(value); // expect: MD5
  }
}

const re = /['"]createHash\(/, half = 1 / 2, quote = "'";
document.write(`<b>${half}</b> it's createHash('md4')`);
window.crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']); // expect: HMAC-SHA-1
crypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, data); // expect: AES-CBC
