import java.sql.*;
class SafePrivateConstantCaller {
 void run(Connection c) throws Exception { prepare(c,"fixed"); }
 private void prepare(Connection c,String input) throws Exception {
  String sql="SELECT * FROM users WHERE name='"+input+"'";
  c.prepareStatement(sql);
 }
}
