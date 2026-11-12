// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        // ruleid: java-path-request-input
        new java.io.File("/srv/documents", name);
    }
    void negative(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        // ok: java-path-request-input
        new java.io.File("/srv/documents", "fixed-public-file.txt");
    }
    void nio(javax.servlet.http.HttpServletRequest request) throws Exception {
        String name = request.getParameter("file");
        // ruleid: java-path-request-input
        java.nio.file.Paths.get(name);
    }
    void spring(@org.springframework.web.bind.annotation.PathVariable String file) throws Exception {
        // ruleid: java-path-request-input
        new java.io.File("/srv/data", file);
    }
}
