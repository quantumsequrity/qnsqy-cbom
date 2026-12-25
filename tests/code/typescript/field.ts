import crypto, { type BinaryLike } from 'crypto';

enum Hash { Md5 = 'md5', Sha1 = 'sha1' }

const DEFAULTS = { algorithm: 'aes-256-cbc' as const };

export class Service {
  private readonly algorithm: string = 'des-cbc';

  constructor(private readonly key: Buffer) {}

  seal(iv: Buffer) {
    return crypto.createCipheriv(this.algorithm, this.key, iv); // expect: DES-CBC
  }

  hash<T extends BinaryLike>(value: T): string {
    return crypto.createHash(Hash.Md5).update(value).digest('hex'); // expect: MD5
  }

  tag(value: string): string {
    return crypto.createHmac('md5', this.key).update(value).digest('base64'); // expect: HMAC-MD5
  }
}
