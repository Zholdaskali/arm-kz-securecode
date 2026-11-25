import java.sql.*;
class UnsafeInline { void run(Connection connection, String input) throws Exception { try (Statement statement=connection.createStatement()) { statement.executeUpdate("DELETE FROM users WHERE name='"+input+"'"); } } }
