import java.sql.*;
class UnsafeConcatenation { void run(Connection connection, String input) throws Exception { try (Statement statement=connection.createStatement()) { String sql="SELECT * FROM users WHERE name='"+input+"'"; statement.executeQuery(sql); } } }
