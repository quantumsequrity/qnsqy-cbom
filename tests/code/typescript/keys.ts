import * as crypto from 'node:crypto';

const DIGEST: string = 'md5';

export interface Options {
  createHash(name: string): string;
}

export function fingerprint(data: Buffer): string {
  return crypto.createHash(DIGEST).update(data).digest('hex'); // expect: MD5
}

export async function make(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey( // expect: RSA-PKCS1-1.5-SHA-1-1024
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, hash: 'SHA-1' },
    true,
    ['sign', 'verify'],
  );
}

export function exchange(): void {
  crypto.createECDH('secp256k1'); // expect: ECDH-secp256k1
  crypto.createDiffieHellman(512); // expect: FFDH-512
}

export const describe = (value: string): string => `description of ${value}: md5`;
