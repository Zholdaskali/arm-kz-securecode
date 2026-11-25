import java.sql.*;
class UnsafeClassic { void run(Connection connection, String input) throws Exception { Statement statement=connection.createStatement(); statement.execute(input); } }
