package demo;
public class SafeHash {
    // SAFE-HASH: general-purpose digest; not a password-storage example.
    public byte[] digest(byte[] input) throws Exception {
        return java.security.MessageDigest.getInstance("SHA-256").digest(input);
    }
}
