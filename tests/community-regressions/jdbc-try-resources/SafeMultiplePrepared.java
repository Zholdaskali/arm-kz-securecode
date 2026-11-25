import java.sql.*;
class SafeMultiplePrepared { void run(Connection connection, String input) throws Exception { try (Connection other=connection; PreparedStatement statement=connection.prepareStatement("SELECT * FROM users WHERE name=?")) { statement.setString(1,input); statement.executeQuery(); } } }
