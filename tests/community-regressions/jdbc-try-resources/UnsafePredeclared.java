import java.sql.*;
class UnsafePredeclared { void run(Connection connection, String input) throws Exception { Statement statement=connection.createStatement(); try (statement) { statement.execute(input); } } }
