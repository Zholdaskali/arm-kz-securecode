import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeCatch { public void run(String input, JdbcTemplate jdbc) { try { if (!input.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { throw new IllegalArgumentException(); } } catch (IllegalArgumentException ex) {}jdbc.execute("select * from \"" + input + "\""); } }
