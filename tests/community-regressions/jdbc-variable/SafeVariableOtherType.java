import java.sql.*;
class SafeVariableOtherType { void run(Connection connection,String input) throws Exception { String sql="SELECT * FROM users WHERE name='"+input+"'"; Fake other=new Fake(); other.prepareStatement(sql); } static class Fake { void prepareStatement(String value) {} } }
