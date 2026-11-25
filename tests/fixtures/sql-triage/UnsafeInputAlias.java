import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeInputAlias {
 private JdbcTemplate jdbc;
 public String join(String alias) { return "select * from customer " + alias + " where " + alias + ".name = ?"; }
 public void run(String input) { String sql = join(input); jdbc.queryForList(sql, input); }
}
