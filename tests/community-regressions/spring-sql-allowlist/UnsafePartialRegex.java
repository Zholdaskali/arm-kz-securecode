import org.springframework.jdbc.core.JdbcTemplate;
class UnsafePartialRegex { public void run(String input, JdbcTemplate jdbc) { if (!input.matches("^[a-zA-Z_].*$")) { throw new IllegalArgumentException(); }jdbc.execute("select * from \"" + input + "\""); } }
