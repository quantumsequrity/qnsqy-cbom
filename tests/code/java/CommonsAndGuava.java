import com.google.common.hash.Hashing;
import org.apache.commons.codec.digest.Crypt;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;
import org.apache.commons.codec.digest.Md5Crypt;
import org.apache.commons.codec.digest.MessageDigestAlgorithms;

/** DigestUtils.md2Hex(text) in a comment */
class CommonsAndGuava {
    String work(String text, byte[] key, String stored) {
        String a = DigestUtils.md5Hex(text); // expect: MD5
        String b = DigestUtils.shaHex(text); // expect: SHA-1
        byte[] c = DigestUtils.sha256(text); // expect: SHA-256
        byte[] d = DigestUtils.getSha512Digest().digest(key); // expect: SHA-512
        byte[] e = new DigestUtils(MessageDigestAlgorithms.SHA_1).digest(text); // expect: SHA-1
        byte[] f = DigestUtils.getDigest("MD2").digest(key); // expect: MD2
        String g = HmacUtils.hmacSha1Hex(key, key); // expect: HMAC-SHA-1
        String h = new HmacUtils(HmacAlgorithms.HMAC_MD5, key).hmacHex(text); // expect: HMAC-MD5
        String i = Md5Crypt.md5Crypt(key); // expect: md5crypt
        String j = Crypt.crypt(text, stored); // expect: Unknown (chosen at run time)
        String k = Hashing.sha1().hashBytes(key).toString(); // expect: SHA-1
        String l = Hashing.hmacSha256(key).hashBytes(key).toString(); // expect: HMAC-SHA-256
        return "DigestUtils.md5(text)";
    }
}
