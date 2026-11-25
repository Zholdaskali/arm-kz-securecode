import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeContinue { public void run(String input, JdbcTemplate jdbc) { if (!input.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { System.out.println(input); }jdbc.execute("select * from \"" + input + "\""); } }
