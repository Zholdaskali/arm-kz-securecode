// Synthetic scanner fixtures only. Never build or execute.
import java.util.Random;
import java.security.SecureRandom;
class RuleExample {
    void positive() throws Exception {
        // ruleid: java-predictable-random
        new Random();
    }
    void negative() throws Exception {
        // ok: java-predictable-random
        new SecureRandom();
    }
}
