package kz.afm.demo;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

// TEST ONLY: example of a legacy digest used for document integrity.
// Never executed by the scanner or self-test.
public class LegacyDigest {
    public byte[] documentDigest(String document) throws Exception {
        return MessageDigest.getInstance("MD5").digest(document.getBytes(StandardCharsets.UTF_8));
    }
}
