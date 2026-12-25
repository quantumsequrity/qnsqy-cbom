package com.example.legacy;

import java.security.*;
import javax.crypto.*;
import javax.crypto.spec.*;

/**
 * Cipher.getInstance("DES") in a comment is no call.
 */
public class LegacyCrypto {
    private static final String ALGORITHM = "DESede/CBC/PKCS5Padding";
    private static final String description = "MD5 of the message";
    private String algorithm = System.getProperty("algorithm");

    public byte[] encrypt(byte[] in, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding"); // expect: DES-ECB
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(in);
    }

    public Cipher triple() throws Exception {
        return Cipher.getInstance(ALGORITHM); // expect: 3DES-CBC
    }

    public Cipher configured() throws Exception {
        return Cipher.getInstance(algorithm); // expect: Unknown (chosen at run time)
    }

    public Cipher joined(String mode) throws Exception {
        Cipher c = Cipher.getInstance("AES/" + "CBC/PKCS5Padding"); // expect: AES-CBC
        return Cipher.getInstance("Blowfish/" + mode); // expect: Blowfish
    }

    public byte[] hash(byte[] in) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("MD5"); // expect: MD5
        MessageDigest sha = MessageDigest.getInstance("SHA-1"); // expect: SHA-1
        md.update(in);
        return md.digest();
    }

    public KeyPair pair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA"); // expect: RSA-1024
        generator.initialize(1024);
        KeyPairGenerator small = KeyPairGenerator.getInstance("DSA"); // expect: DSA
        return generator.generateKeyPair();
    }

    public SecretKey key() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES"); // expect: AES-128
        generator.init(128);
        return generator.generateKey();
    }

    public byte[] sign(PrivateKey key, byte[] in) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA"); // expect: RSA-PKCS1-1.5-SHA-1
        signature.initSign(key);
        signature.update(in);
        return signature.sign();
    }

    public byte[] mac(byte[] key, byte[] in) throws Exception {
        Mac mac = Mac.getInstance("HmacMD5"); // expect: HMAC-MD5
        mac.init(new SecretKeySpec(key, "RC4")); // expect: RC4
        return mac.doFinal(in);
    }

    public SecretKey fromPassword(char[] password) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1"); // expect: PBKDF2-SHA-1
        return factory.generateSecret(new PBEKeySpec(password));
    }

    public void traps(Registry registry, String text) {
        registry.getInstance("DES");
        System.out.println("Cipher.getInstance(\"RC4\")");
        String aes_table = "AES";
        if ("MD5".equals(description)) {
            log("SHA-1 is " + text);
        }
        md5(text);
    }

    private static String md5(String text) {
        return text;
    }
}
