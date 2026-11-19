// Reserved before rule changes. Evaluate after the candidate is frozen; do not execute.
class HeldoutHttp {
    void sql(javax.servlet.http.HttpServletRequest http, java.sql.Connection connection) throws Exception {
        java.util.List<String> batch = java.util.Collections.list(http.getHeaders("q"));
        String query = "SELECT * FROM documents WHERE name='" + batch.get(0) + "'";
        // ruleid: java-sql-request-input
        connection.prepareStatement(query);
    }
    void command(jakarta.servlet.http.HttpServletRequest http) throws Exception {
        jakarta.servlet.http.Cookie[] incoming = http.getCookies();
        for (int i = 0; i < incoming.length; i++) {
            // ruleid: java-command-request-input
            new ProcessBuilder("/bin/sh", "-c", incoming[i].getValue()).start();
        }
    }
    void path(jakarta.servlet.http.HttpServletRequest http, java.nio.file.Path folder) {
        java.util.Enumeration<String> collection = http.getHeaders("attachment");
        while (collection.hasMoreElements()) {
            String filename = collection.nextElement();
            // ruleid: java-path-request-input
            folder.resolve(filename);
        }
    }
    void url(javax.servlet.http.HttpServletRequest http) {
        javax.servlet.http.Cookie[] first = http.getCookies();
        javax.servlet.http.Cookie[] alias = first;
        String address = alias[0].getValue();
        // ruleid: java-ssrf-request-input
        java.net.URI.create(address);
    }
    void html(javax.servlet.http.HttpServletRequest http, javax.servlet.http.HttpServletResponse output) throws Exception {
        output.setContentType("text/html");
        java.util.List<String> labels = java.util.Collections.list(http.getHeaders("label"));
        // ruleid: java-xss-request-input
        output.getWriter().println(labels.get(0));
    }
    void safeSql(jakarta.servlet.http.HttpServletRequest http, java.sql.Connection connection) throws Exception {
        String term = http.getCookies()[0].getValue();
        // ok: java-sql-request-input
        connection.prepareStatement("SELECT * FROM documents WHERE name=?").setString(1, term);
    }
    void safeCommand(javax.servlet.http.HttpServletRequest http) throws Exception {
        String ignored = http.getHeaders("q").nextElement();
        // ok: java-command-request-input
        new ProcessBuilder("/usr/bin/printf", "public").start();
    }
    void safePath(jakarta.servlet.http.HttpServletRequest http) {
        jakarta.servlet.http.Cookie[] incoming = http.getCookies();
        jakarta.servlet.http.Cookie own = new jakarta.servlet.http.Cookie("file", "public.pdf");
        // ok: java-path-request-input
        new java.io.File("/srv/docs", own.getValue());
    }
    void safeUrl(javax.servlet.http.HttpServletRequest http) throws Exception {
        java.util.Enumeration<String> ignored = http.getHeaders("url");
        // ok: java-ssrf-request-input
        new java.net.URL("https://example.invalid/public");
    }
    void safeHtml(javax.servlet.http.HttpServletRequest http, javax.servlet.http.HttpServletResponse output) throws Exception {
        String ignored = http.getCookies()[0].getValue();
        output.setContentType("text/html");
        // ok: java-xss-request-input
        output.getWriter().write("public");
    }
}
