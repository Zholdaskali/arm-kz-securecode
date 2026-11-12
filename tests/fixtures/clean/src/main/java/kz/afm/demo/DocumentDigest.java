package kz.afm.demo;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

public class DocumentDigest {
    public byte[] documentDigest(String document) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(document.getBytes(StandardCharsets.UTF_8));
    }
}
