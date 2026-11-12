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
    void unrelated(DemoConfiguration config) {
        // ok: java-cookie-secure-disabled
        config.setSecure(false);
    }
    static class DemoConfiguration { void setSecure(boolean value) {} }
    void legacy(javax.servlet.http.Cookie cookie) {
        // ruleid: java-cookie-secure-disabled
        cookie.setSecure(false);
    }
}
