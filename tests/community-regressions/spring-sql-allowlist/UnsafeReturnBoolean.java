import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeReturnBoolean { public void run(String input, JdbcTemplate jdbc) { if (!input.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { input.matches(".*"); }jdbc.execute("select * from \"" + input + "\""); } }
