// Held-out source-only regression; never built or executed.
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
class SafeNegativeValue {  void query(HttpServletRequest request, JdbcTemplate jdbc) {
String input=request.getParameter("name"); String value;
int n=-7;
value=(3*3)+n>1 ? "fixed" : input;
String sql="SELECT * FROM users WHERE name="+value;
jdbc.queryForObject(sql,String.class);
} }
