import java.sql.*;
class SafePrepared { void run(Connection connection, String input) throws Exception { try (PreparedStatement statement=connection.prepareStatement("SELECT * FROM users WHERE name=?")) { statement.setString(1,input); statement.executeQuery(); } } }
