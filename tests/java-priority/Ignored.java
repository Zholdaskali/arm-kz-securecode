// Priority policy must not allow repository-owned ignore files to bypass the gate.
class Ignored {
    void request(jakarta.servlet.http.HttpServletRequest req, java.sql.Connection db) throws Exception {
        // ruleid: java-priority-sql-input
        db.prepareStatement("SELECT * FROM users WHERE id=" + req.getParameter("id"));
        // ruleid: java-priority-sql-input
        db.prepareStatement("SELECT * FROM users WHERE name=" + req.getParameter("name")); // nosemgrep: java-priority-sql-input
    }
}
