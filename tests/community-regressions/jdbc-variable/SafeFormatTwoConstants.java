import java.sql.*;
class SafeFormatTwoConstants { void run(Connection connection,String input) throws Exception { connection.prepareStatement(String.format("SELECT %s%s", "1", "")); } static class Fake { void prepareStatement(String value) {} } }
