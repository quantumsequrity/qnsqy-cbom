package com.example

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/* Mac.getInstance("HmacMD5") /* nested */ is a comment */
const val TRANSFORMATION = "AES/ECB/PKCS5Padding"

class Crypto(private val name: String) {
    fun md5(text: String): ByteArray =
        MessageDigest.getInstance("MD5").digest(text.toByteArray()) // expect: MD5

    fun encrypt(key: ByteArray, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION) // expect: AES-ECB
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
        return cipher.doFinal(data)
    }

    fun other(): Cipher = Cipher.getInstance(name) // expect: Unknown (chosen at run time)

    fun rc4() = Cipher.getInstance("RC4") // expect: RC4

    fun traps() {
        println("the description says MessageDigest.getInstance(\"SHA-1\")")
        md5("DES")
        val des = "DES"
    }
}
