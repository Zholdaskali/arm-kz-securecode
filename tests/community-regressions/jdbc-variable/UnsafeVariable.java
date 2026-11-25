import java.sql.*;
class UnsafeVariable { void run(Connection connection,String input) throws Exception { String sql="SELECT * FROM users WHERE name='"+input+"'"; connection.prepareStatement(sql); } static class Fake { void prepareStatement(String value) {} } }
