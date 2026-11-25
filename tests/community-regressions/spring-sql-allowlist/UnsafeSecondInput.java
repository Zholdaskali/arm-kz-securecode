import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeSecondInput { public void run(String other, String input, JdbcTemplate jdbc) { if (!input.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { throw new IllegalArgumentException(); }jdbc.execute("select * from \"" + other + "\""); } }
