import java.sql.*;
class UnsafeVariableResource { void run(Connection connection,String input) throws Exception { String sql="SELECT * FROM users WHERE name='"+input+"'"; try (PreparedStatement result=connection.prepareStatement(sql)) { result.execute(); } } static class Fake { void prepareStatement(String value) {} } }
