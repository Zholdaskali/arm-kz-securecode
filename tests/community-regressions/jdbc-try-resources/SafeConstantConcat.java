import java.sql.*;
class SafeConstantConcat { void run(Connection connection, String input) throws Exception { try (Statement statement=connection.createStatement()) { statement.executeQuery("SELECT " + "1"); } } }
