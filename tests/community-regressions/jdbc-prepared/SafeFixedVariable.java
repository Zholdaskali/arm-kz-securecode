import java.sql.*;
class SafeFixedVariable { void run(Connection connection,String input) throws Exception { String sql="SELECT 1"; connection.prepareStatement(sql); } static class Fake { void prepareStatement(String value) {} } }
