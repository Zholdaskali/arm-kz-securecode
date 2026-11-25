import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeFieldReceiver {
 String name; JdbcTemplate jdbc;
 JdbcTemplate change() { name = System.getenv("TABLE"); return jdbc; }
 public void run(String input) {
  name = input;
  if (!name.matches("^[a-zA-Z_][a-zA-Z0-9_]*$")) { throw new IllegalArgumentException(); }
  change().execute("select * from \"" + name + "\"");
 }
}
