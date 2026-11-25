import java.sql.*;
class UnsafeFullyQualified { void run(Connection connection, String input) throws Exception { try (java.sql.Statement statement=connection.createStatement()) { statement.execute(input); } } }
