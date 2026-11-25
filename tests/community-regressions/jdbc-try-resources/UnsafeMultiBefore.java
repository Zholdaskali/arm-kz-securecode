import java.sql.*;
class UnsafeMultiBefore { void run(Connection connection, String input) throws Exception { try (Connection other=connection; Statement statement=other.createStatement()) { statement.executeQuery(input); } } }
