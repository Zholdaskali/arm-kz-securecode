// Synthetic scanner fixtures only. Never build or execute.
import java.security.MessageDigest;
class RuleExample {
    void positive() throws Exception {
        // ruleid: java-insecure-md5
        MessageDigest.getInstance("MD5");
    }
    void negative() throws Exception {
        // ok: java-insecure-md5
        MessageDigest.getInstance("SHA-256");
    }
    void qualified() throws Exception {
        // ruleid: java-insecure-md5
        java.security.MessageDigest.getInstance("MD5");
    }
    void lowerCase() throws Exception {
        // ruleid: java-insecure-md5
        java.security.MessageDigest.getInstance("md5");
    }
}
