// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(jakarta.servlet.http.Cookie cookie) throws Exception {
        // ruleid: java-cookie-secure-disabled
        cookie.setSecure(false);
    }
    void negative(jakarta.servlet.http.Cookie cookie) throws Exception {
        // ok: java-cookie-secure-disabled
        cookie.setSecure(true);
    }
}
