// Held-out source-only regression; never built or executed.
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeOctalOperand {  void query(HttpServletRequest request, JdbcTemplate jdbc) {
String input=request.getParameter("name"); String value;
int n=1;
value=(010*1)+n>9 ? "fixed" : input;
String sql="SELECT * FROM users WHERE name="+value;
jdbc.queryForObject(sql,String.class);
} }
