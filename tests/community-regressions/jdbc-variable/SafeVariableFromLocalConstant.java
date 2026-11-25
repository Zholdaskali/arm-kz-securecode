import java.sql.*;
class SafeVariableFromLocalConstant { void run(Connection connection,String input) throws Exception { String trusted="fixed"; String sql="SELECT * FROM users WHERE name='"+trusted+"'"; connection.prepareStatement(sql); } static class Fake { void prepareStatement(String value) {} } }
