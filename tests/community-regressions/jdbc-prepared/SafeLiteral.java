import java.sql.*;
class SafeLiteral { void run(Connection connection,String input) throws Exception { connection.prepareStatement("SELECT 1"); } static class Fake { void prepareStatement(String value) {} } }
