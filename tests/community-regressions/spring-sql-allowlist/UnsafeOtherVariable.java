import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeOtherVariable { public void run(String input, JdbcTemplate jdbc) { String checked = "table";if (!checked.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { throw new IllegalArgumentException(); }jdbc.execute("select * from \"" + input + "\""); } }
