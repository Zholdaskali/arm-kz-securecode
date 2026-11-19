// Inert production-like SQL fixtures; never build or execute.
class ProductionSql {
 void executeKeys(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  statement.execute(sql, 1);
 }
 void updateKeys(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  statement.executeUpdate(sql, 1);
 }
 void largeUpdate(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  statement.executeLargeUpdate(sql);
 }
 void batch(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  statement.addBatch(sql);
 }
 void call(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  connection.prepareCall(sql);
 }
 void list(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  jdbc.queryForList(sql);
 }
 void object(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  jdbc.queryForObject(sql, String.class);
 }
 void query(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  jdbc.query(sql, mapper);
 }
 void update(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  jdbc.update(sql);
 }
 void execute(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String sql = "SELECT * FROM records WHERE name=" + request.getParameter("name");
  // ruleid: java-sql-request-input
  jdbc.execute(sql);
 }
 void fromCookieValue(@org.springframework.web.bind.annotation.CookieValue("name") String input, java.sql.Connection connection) throws Exception {
  // ruleid: java-sql-request-input
  connection.prepareStatement("SELECT * FROM records WHERE name=" + input);
 }
 void fromRequestPart(@org.springframework.web.bind.annotation.RequestPart("name") String input, java.sql.Connection connection) throws Exception {
  // ruleid: java-sql-request-input
  connection.prepareStatement("SELECT * FROM records WHERE name=" + input);
 }
 void safeList(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String input = request.getParameter("name");
  // ok: java-sql-request-input
  jdbc.queryForList("SELECT * FROM records WHERE name=?", input);
 }
 void safeUpdate(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String input = request.getParameter("name");
  // ok: java-sql-request-input
  jdbc.update("UPDATE records SET name=?", input);
 }
 void safeObject(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String input = request.getParameter("name");
  // ok: java-sql-request-input
  jdbc.queryForObject("SELECT name FROM records WHERE name=?", String.class, input);
 }
 void safeQuery(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String input = request.getParameter("name");
  // ok: java-sql-request-input
  jdbc.query("SELECT name FROM records WHERE name=?", mapper, input);
 }
 void safePrepared(jakarta.servlet.http.HttpServletRequest request, java.sql.Statement statement, java.sql.Connection connection, org.springframework.jdbc.core.JdbcTemplate jdbc, org.springframework.jdbc.core.RowMapper mapper) throws Exception {
  String input = request.getParameter("name");
  // ok: java-sql-request-input
  connection.prepareStatement("SELECT name FROM records WHERE name=?");
 }
}
