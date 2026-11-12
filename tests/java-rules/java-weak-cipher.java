// Synthetic scanner fixtures only. Never build or execute.
import javax.crypto.Cipher;
class RuleExample {
    void positive() throws Exception {
        // ruleid: java-weak-cipher
        Cipher.getInstance("DES/CBC/PKCS5Padding");
    }
    void negative() throws Exception {
        // ok: java-weak-cipher
        Cipher.getInstance("AES/GCM/NoPadding");
    }
    void variants() throws Exception {
        // ruleid: java-weak-cipher
        Cipher.getInstance("DESede/CBC/PKCS5Padding");
        // ruleid: java-weak-cipher
        Cipher.getInstance("RC4");
    }
}
