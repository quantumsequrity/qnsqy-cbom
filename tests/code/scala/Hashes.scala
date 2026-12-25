package example

import java.security.{KeyPairGenerator, MessageDigest}
import javax.crypto.Mac

object Hashes {
  // MessageDigest.getInstance("MD2")
  private val Weak = "MD5"

  def weak(in: Array[Byte]): Array[Byte] =
    MessageDigest.getInstance(Weak).digest(in) // expect: MD5

  def strong(in: Array[Byte]): Array[Byte] =
    MessageDigest.getInstance("SHA-256").digest(in) // expect: SHA-256

  def tag(): Mac = Mac.getInstance("HmacSHA1") // expect: HMAC-SHA-1

  def keys(): KeyPairGenerator = {
    val g = KeyPairGenerator.getInstance("RSA") // expect: RSA-2048
    g.initialize(2048)
    g
  }

  def describe(name: String): String = s"the hash $name, MD5 by default"
}
