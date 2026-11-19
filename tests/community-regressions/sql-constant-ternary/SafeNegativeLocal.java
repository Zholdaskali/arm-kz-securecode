// Inert source-only regression; never built or executed.
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
class SafeNegativeLocal { void query(HttpServletRequest request, JdbcTemplate jdbc) {
String input=request.getParameter("name"); String value;
int n=-10;
value=(8*8)+n>20 ? "fixed" : input;
String sql="SELECT * FROM users WHERE name="+value;
jdbc.queryForObject(sql,String.class);
} }
