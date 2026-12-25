package field

import javax.crypto.Cipher
import java.security.{MessageDigest => MD}

class Field(algorithm: String = "DES") {
  val text = """MessageDigest.getInstance("MD5")"""
  lazy val cipher = Cipher getInstance "DESede/ECB/PKCS5Padding" // not-seen: 3DES-ECB
  def digest = MD.getInstance("MD5") // expect: MD5
  def other = Cipher.getInstance(algorithm) // expect: Unknown (chosen at run time)
}
