import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeNoGuard { public void run(String input, JdbcTemplate jdbc) { jdbc.execute("select * from \"" + input + "\""); } }
