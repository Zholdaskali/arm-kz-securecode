import java.sql.*;
class SafeFormatLiteral { void run(Connection connection,String input) throws Exception { connection.prepareStatement(String.format("SELECT 1")); } static class Fake { void prepareStatement(String value) {} } }
