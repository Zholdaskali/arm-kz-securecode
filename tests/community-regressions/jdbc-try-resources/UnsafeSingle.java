import java.sql.*;
class UnsafeSingle { void run(Connection connection, String input) throws Exception { try (Statement statement=connection.createStatement()) { statement.executeQuery(input); } } }
