import java.sql.*;
class UnsafeMultiAfter { void run(Connection connection, String input) throws Exception { try (Statement statement=connection.createStatement(); Connection other=connection) { statement.executeQuery(input); } } }
