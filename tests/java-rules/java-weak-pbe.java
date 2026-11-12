// Synthetic scanner fixtures only. Never build or execute.
import javax.crypto.SecretKeyFactory;
class RuleExample {
    void positive() throws Exception {
        // ruleid: java-weak-pbe
        SecretKeyFactory.getInstance("PBEWithMD5AndDES");
    }
    void negative() throws Exception {
        // ok: java-weak-pbe
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    }
}
