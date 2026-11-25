import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeGuardBranch { public void run(String input, JdbcTemplate jdbc) { if (System.nanoTime() > 0) {if (!input.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { throw new IllegalArgumentException(); }}jdbc.execute("select * from \"" + input + "\""); } }
