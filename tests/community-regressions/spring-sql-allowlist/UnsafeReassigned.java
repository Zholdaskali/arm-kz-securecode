import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeReassigned { public void run(String input, JdbcTemplate jdbc) { if (!input.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { throw new IllegalArgumentException(); }input = System.getenv("TABLE");jdbc.execute("select * from \"" + input + "\""); } }
