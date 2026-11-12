// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String url = request.getParameter("url");
        // ruleid: java-ssrf-request-input
        new java.net.URL(url);
    }
    void negative(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String url = request.getParameter("url");
        // ok: java-ssrf-request-input
        new java.net.URL("https://service.example.invalid/status");
    }
    void uri(javax.servlet.http.HttpServletRequest request) throws Exception {
        String url = request.getParameter("url");
        // ruleid: java-ssrf-request-input
        java.net.URI.create(url);
    }
    void spring(@org.springframework.web.bind.annotation.RequestParam String url) throws Exception {
        // ruleid: java-ssrf-request-input
        new java.net.URL(url);
    }
}
