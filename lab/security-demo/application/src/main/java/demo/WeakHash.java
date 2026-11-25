package demo;
public class WeakHash {
    // HASH-01: unsuitable for security-sensitive integrity checks.
    public byte[] digest(byte[] input) throws Exception {
        java.security.MessageDigest hash = java.security.MessageDigest.getInstance("MD5");
        return hash.digest(input);
    }
}
