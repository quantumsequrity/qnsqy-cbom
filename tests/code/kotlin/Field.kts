import java.security.KeyPairGenerator
import java.security.MessageDigest

object Field {
    private val digest: MessageDigest by lazy { MessageDigest.getInstance("SHA1") } // expect: SHA-1
    fun String.hashed(algorithm: String = "MD5"): String =
        MessageDigest.getInstance(algorithm) // expect: Unknown (chosen at run time)
            .digest(toByteArray())
            .joinToString("") { "%02x".format(it) }

    fun keys() = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) } // expect: RSA-1024
    val raw = """Cipher.getInstance("DES")"""
    val shown = "${MessageDigest.getInstance("MD5")}" // expect: MD5
}
