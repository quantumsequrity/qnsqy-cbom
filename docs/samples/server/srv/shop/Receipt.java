import java.security.MessageDigest;
import javax.crypto.Cipher;

class Receipt {
    static byte[] number(byte[] order) throws Exception {
        return MessageDigest.getInstance("MD5").digest(order);
    }

    static Cipher card() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
}
