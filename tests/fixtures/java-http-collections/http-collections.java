// Local inert regressions. Never compile or execute.
class HttpCollections {
    void headerSql(javax.servlet.http.HttpServletRequest request, java.sql.Statement stmt) throws Exception {
        java.util.Enumeration<String> values = request.getHeaders("x-search");
        String input = values.nextElement();
        // ruleid: java-sql-request-input
        stmt.executeQuery("SELECT * FROM records WHERE name='" + input + "'");
    }
    void headerCommand(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String input = request.getHeaders("x-command").nextElement();
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(input);
    }
    void headerPath(jakarta.servlet.http.HttpServletRequest request) {
        java.util.Enumeration<String> values = request.getHeaders("x-file");
        // ruleid: java-path-request-input
        new java.io.File("/srv/data", values.nextElement());
    }
    void headerUrl(javax.servlet.http.HttpServletRequest request) throws Exception {
        // ruleid: java-ssrf-request-input
        new java.net.URL(request.getHeaders("x-url").nextElement());
    }
    void headerHtml(jakarta.servlet.http.HttpServletRequest request, jakarta.servlet.http.HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        // ruleid: java-xss-request-input
        response.getWriter().write(request.getHeaders("x-label").nextElement());
    }
    void cookieSql(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement stmt) throws Exception {
        for (jakarta.servlet.http.Cookie cookie : request.getCookies()) {
            // ruleid: java-sql-request-input
            stmt.executeQuery("SELECT * FROM records WHERE name='" + cookie.getValue() + "'");
        }
    }
    void cookieCommand(javax.servlet.http.HttpServletRequest request) throws Exception {
        javax.servlet.http.Cookie[] cookies = request.getCookies();
        String input = cookies[0].getValue();
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(input);
    }
    void cookiePath(javax.servlet.http.HttpServletRequest request) {
        for (javax.servlet.http.Cookie cookie : request.getCookies()) {
            String input = cookie.getValue();
            // ruleid: java-path-request-input
            new java.io.File("/srv/data", input);
        }
    }
    void cookieUrl(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        // ruleid: java-ssrf-request-input
        new java.net.URL(request.getCookies()[0].getValue());
    }
    void cookieHtml(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {
        response.setContentType("text/html");
        for (javax.servlet.http.Cookie cookie : request.getCookies()) {
            // ruleid: java-xss-request-input
            response.getWriter().write(cookie.getValue());
        }
    }
    void safeHeaderSql(javax.servlet.http.HttpServletRequest request, java.sql.PreparedStatement stmt) throws Exception {
        String input = request.getHeaders("x-search").nextElement();
        stmt.setString(1, input);
        // ok: java-sql-request-input
        stmt.executeQuery();
    }
    void safeHeaderCommand(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String unused = request.getHeaders("x-command").nextElement();
        // ok: java-command-request-input
        Runtime.getRuntime().exec("fixed-public-command");
    }
    void safeCookiePath(javax.servlet.http.HttpServletRequest request) {
        javax.servlet.http.Cookie cookie = request.getCookies()[0];
        String unused = cookie.getValue();
        // ok: java-path-request-input
        new java.io.File("/srv/data/public.txt");
    }
    void serverCookieSql(java.sql.Statement stmt) throws Exception {
        jakarta.servlet.http.Cookie cookie = new jakarta.servlet.http.Cookie("label", "public");
        // ok: java-sql-request-input
        stmt.executeQuery("SELECT * FROM records WHERE name='" + cookie.getValue() + "'");
    }
    void serverCookiePath() {
        javax.servlet.http.Cookie cookie = new javax.servlet.http.Cookie("file", "public.txt");
        // ok: java-path-request-input
        new java.io.File("/srv/data", cookie.getValue());
    }
    void unrelatedLookalike(LocalRequest local, java.sql.Statement stmt) throws Exception {
        // ok: java-sql-request-input
        stmt.executeQuery(local.getHeaders("label").nextElement());
    }
    void unrelatedCookie(LocalRequest local) {
        // ok: java-path-request-input
        new java.io.File(local.getCookies()[0].getValue());
    }
    static class LocalRequest {
        java.util.Enumeration<String> getHeaders(String label) { return java.util.Collections.enumeration(java.util.List.of("public")); }
        javax.servlet.http.Cookie[] getCookies() { return new javax.servlet.http.Cookie[] { new javax.servlet.http.Cookie("file", "public.txt") }; }
    }
}
