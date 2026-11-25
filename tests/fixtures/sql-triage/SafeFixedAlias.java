import org.springframework.jdbc.core.JdbcTemplate;
class SafeFixedAlias {
 private JdbcTemplate jdbc;
 public String join(String alias) { return "select * from customer " + alias + " where " + alias + ".name = ?"; }
 public void run(String input) { String sql = join("c"); jdbc.queryForList(sql, input); }
}
