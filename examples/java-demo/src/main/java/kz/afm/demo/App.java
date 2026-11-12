package kz.afm.demo;

import java.security.MessageDigest;

public class App {
    public static void main(String[] args) throws Exception {
        // Учебный пример: только хеширование открытой строки, без секретов.
        MessageDigest digest = MessageDigest.getInstance("MD5");
        System.out.println(digest.digest("training-only".getBytes(java.nio.charset.StandardCharsets.UTF_8)).length);
    }
}
