// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(jakarta.servlet.http.HttpServletRequest request, java.sql.Connection connection) throws Exception {
        String input = request.getParameter("name");
        String sql = "SELECT id FROM users WHERE name='" + input + "'";
        // ruleid: java-sql-request-input
        connection.prepareStatement(sql);
    }
    void negative(jakarta.servlet.http.HttpServletRequest request, java.sql.Connection connection) throws Exception {
        String input = request.getParameter("name");
        // ok: java-sql-request-input
        java.sql.PreparedStatement query = connection.prepareStatement("SELECT id FROM users WHERE name=?");
        query.setString(1, input);
    }
    void statement(javax.servlet.http.HttpServletRequest request, java.sql.Statement statement) throws Exception {
        String sql = "SELECT * FROM items WHERE id=" + request.getParameter("id");
        // ruleid: java-sql-request-input
        statement.executeQuery(sql);
    }
    void spring(@org.springframework.web.bind.annotation.RequestParam String name, java.sql.Connection connection) throws Exception {
        String sql = "SELECT id FROM users WHERE name='" + name + "'";
        // ruleid: java-sql-request-input
        connection.prepareStatement(sql);
    }
    void bound(@org.springframework.web.bind.annotation.RequestParam String name, java.sql.Connection connection) throws Exception {
        // ok: java-sql-request-input
        java.sql.PreparedStatement query = connection.prepareStatement("SELECT id FROM users WHERE name=?");
        query.setString(1, name);
    }
}
