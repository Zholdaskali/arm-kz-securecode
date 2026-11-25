import java.sql.*;
class UnsafeFinal { void run(Connection connection, String input) throws Exception { try (final Statement statement=connection.createStatement()) { statement.executeQuery(input); } } }
