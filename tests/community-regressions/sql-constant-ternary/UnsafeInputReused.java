// Inert source-only regression; never built or executed.
import javax.servlet.http.HttpServletRequest;
import org.springframework.jdbc.core.JdbcTemplate;
class UnsafeInputReused { void query(HttpServletRequest request, JdbcTemplate jdbc) {
String input=request.getParameter("name"); String value;
int n=106;
value=(7*18)+n>200 ? "fixed" : input;
value=input;
String sql="SELECT * FROM users WHERE name="+value;
jdbc.queryForObject(sql,String.class);
} }
