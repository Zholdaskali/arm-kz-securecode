// Inert detection fixtures. Never compile or execute.
class Priority {
    void sql(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
        String value = req.getParameter("id");
        // ruleid: java-priority-sql-input
        db.prepareStatement("SELECT * FROM users WHERE id=" + value);
        // ok: java-priority-sql-input
        java.sql.PreparedStatement safe = db.prepareStatement("SELECT * FROM users WHERE id=?");
        safe.setString(1, value);
    }
    void legacy(javax.servlet.http.HttpServletRequest req, java.sql.Statement db) throws Exception {
        // ruleid: java-priority-sql-input
        db.executeQuery("SELECT * FROM users WHERE name='" + req.getHeader("name") + "'");
        // ok: java-priority-sql-input
        db.executeQuery("SELECT 1");
    }
    void spring(@org.springframework.web.bind.annotation.RequestParam("q") String q,
                org.springframework.jdbc.core.JdbcTemplate db) {
        // ruleid: java-priority-sql-input
        db.queryForList("SELECT * FROM users WHERE name='" + q + "'");
        // ok: java-priority-sql-input
        db.queryForList("SELECT * FROM users WHERE name=?", q);
    }
    void shell(jakarta.servlet.http.HttpServletRequest req) throws Exception {
        String value = req.getParameter("cmd");
        // ruleid: java-priority-shell-input
        new ProcessBuilder("/bin/sh", "-c", value).start();
        // ok: java-priority-shell-input
        new ProcessBuilder("/usr/bin/printf", "%s", value).start();
        // ok: java-priority-shell-input
        new ProcessBuilder("/bin/sh", "-c", "printf fixed").start();
    }
    void runtime(javax.servlet.http.HttpServletRequest req) throws Exception {
        String value = req.getParameter("cmd");
        // ruleid: java-priority-shell-input
        Runtime.getRuntime().exec(new String[]{"bash", "-c", value});
        // ok: java-priority-shell-input
        Runtime.getRuntime().exec(new String[]{"/usr/bin/printf", "%s", value});
    }
    void springShell(@org.springframework.web.bind.annotation.RequestParam String value) throws Exception {
        // ruleid: java-priority-shell-input
        new ProcessBuilder("sh", "-c", value).start();
    }
    // A similarly named business method is not an HTTP input source.
    static class Configuration { String getParameter(String name) { return name; } }
    void unrelated(Configuration config, java.sql.Connection db) throws Exception {
        // ok: java-priority-sql-input
        db.prepareStatement("SELECT * FROM users WHERE id=" + config.getParameter("id"));
        // ok: java-priority-shell-input
        new ProcessBuilder("sh", "-c", config.getParameter("cmd")).start();
    }
}
