// Synthetic scanner fixtures only. Never build or execute.
import javax.crypto.Cipher;
class RuleExample {
    void positive() throws Exception {
        // ruleid: java-ecb-cipher
        Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
    void negative() throws Exception {
        // ok: java-ecb-cipher
        Cipher.getInstance("AES/GCM/NoPadding");
    }
    void implicitMode() throws Exception {
        // ruleid: java-ecb-cipher
        Cipher.getInstance("AES");
    }
}
