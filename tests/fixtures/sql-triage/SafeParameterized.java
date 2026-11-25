import org.springframework.jdbc.core.JdbcTemplate;
class SafeParameterized { public void run(String input, JdbcTemplate jdbc) { jdbc.queryForList("select * from customer where name = ?", input); } }
