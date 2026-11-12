// Synthetic scanner fixtures only. Never build or execute.
import java.security.MessageDigest;
class RuleExample {
    void positive() throws Exception {
        // ruleid: java-insecure-sha1
        MessageDigest.getInstance("SHA-1");
    }
    void negative() throws Exception {
        // ok: java-insecure-sha1
        MessageDigest.getInstance("SHA-256");
    }
    void alias() throws Exception {
        // ruleid: java-insecure-sha1
        MessageDigest.getInstance("SHA1");
    }
}
