import java.sql.*;
class SafePreparedVar { void run(Connection connection, String input) throws Exception { try (var statement=connection.prepareStatement("SELECT * FROM users WHERE name=?")) { statement.setString(1,input); statement.executeQuery(); } } }
