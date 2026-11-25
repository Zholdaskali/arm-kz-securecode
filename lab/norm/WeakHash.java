package demo;

import java.security.MessageDigest;

public class SafeHash {

    public byte[] digest(byte[] input) throws Exception {
        return MessageDigest
                .getInstance("SHA-256")
                .digest(input);
    }
}