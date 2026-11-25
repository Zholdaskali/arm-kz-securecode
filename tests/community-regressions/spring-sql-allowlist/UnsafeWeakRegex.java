import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeWeakRegex { public void run(String input, JdbcTemplate jdbc) { if (!input.matches(".*")) { throw new IllegalArgumentException(); }jdbc.execute("select * from \"" + input + "\""); } }
