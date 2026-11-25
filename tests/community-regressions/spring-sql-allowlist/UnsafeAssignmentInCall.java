import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeAssignmentInCall { public void run(String input, JdbcTemplate jdbc) { if (!input.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { throw new IllegalArgumentException(); }jdbc.execute("select * from \"" + (input = System.getenv("TABLE")) + "\""); } }
