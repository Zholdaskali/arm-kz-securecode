import java.sql.*;
class UnsafeVariableAssigned { void run(Connection connection,String input) throws Exception { String sql="SELECT * FROM users WHERE name='"+input+"'"; PreparedStatement result=connection.prepareStatement(sql); result.execute(); } static class Fake { void prepareStatement(String value) {} } }
