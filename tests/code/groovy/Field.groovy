import javax.crypto.Cipher
import java.security.MessageDigest

class Field {
    static final String NAME = 'RC2'
    def digest(String text) {
        MessageDigest.getInstance("SHA-1").digest(text.bytes) // expect: SHA-1
    }
    Cipher cipher() { Cipher.getInstance(NAME) } // expect: RC2
    String hash(String s) { s.md5() } // not-seen: MD5
    def log = "${'MD5'} and Cipher.getInstance('DES')"
}
