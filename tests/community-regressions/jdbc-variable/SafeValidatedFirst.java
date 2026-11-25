import java.sql.*;
class SafeValidatedFirst { void run(Connection connection,String input) throws Exception { if (!input.matches("^[a-zA-Z0-9_]+$")) throw new IllegalArgumentException(); String sql="SELECT * FROM users WHERE name='"+input+"'"; connection.prepareStatement(sql); } static class Fake { void prepareStatement(String value) {} } }
