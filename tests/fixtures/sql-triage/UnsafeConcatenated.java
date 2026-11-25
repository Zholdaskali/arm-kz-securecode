import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeConcatenated { public void run(String input, JdbcTemplate jdbc) { jdbc.queryForList("select * from customer where name = '" + input + "'"); } }
