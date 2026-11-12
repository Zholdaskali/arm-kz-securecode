// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(jakarta.servlet.http.Cookie cookie) throws Exception {
        // ruleid: java-cookie-httponly-disabled
        cookie.setHttpOnly(false);
    }
    void negative(jakarta.servlet.http.Cookie cookie) throws Exception {
        // ok: java-cookie-httponly-disabled
        cookie.setHttpOnly(true);
    }
}
