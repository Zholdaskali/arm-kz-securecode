import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeQuotedIdentifier {
 public String escape(String name) { return "\"" + name + "\""; }
 public void run(String input, JdbcTemplate jdbc) { jdbc.execute("select * from " + escape(input)); }
}
