package com.example.field;

import javax.crypto.Cipher;
import java.security.MessageDigest;

@SuppressWarnings("DES")
public final class Field {
    enum Kind { MD5, SHA1, DES }

    static final String[] NAMES = {"MD5", "SHA-1"};
    protected String cipherName = "DES/CBC/PKCS5Padding";

    Object[] all(boolean old, Kind kind) throws Exception {
        return new Object[] {
            Cipher.getInstance("DES/CBC/PKCS5Padding", "SunJCE"), // expect: DES-CBC
            Cipher.getInstance(this.cipherName), // expect: DES-CBC
            MessageDigest.getInstance(old ? "MD5" : "SHA-256"), // expect: Unknown (chosen at run time)
            MessageDigest.getInstance(NAMES[0]), // expect: Unknown (chosen at run time)
            java.security.MessageDigest
                .getInstance("MD2"), // expect: MD2
            javax.crypto.KeyGenerator.getInstance("DESede"), // expect: 3DES
            java.security.Signature.getInstance("MD5withRSA"), // expect: RSA-PKCS1-1.5-MD5
            java.security.KeyStore.getInstance("JKS"),
            Class.forName("java.security.MessageDigest").getMethod("getInstance", String.class).invoke(null, "MD5"), // not-seen: MD5
            Hashing.md5(), // expect: MD5
        };
    }

    Cipher retry() throws Exception {
        try {
            return Cipher.getInstance("RSA/ECB/PKCS1Padding"); // expect: RSA-PKCS1-1.5
        } catch (Exception e) {
            throw new IllegalStateException("no Cipher.getInstance(\"RSA\")", e);
        }
    }
}
