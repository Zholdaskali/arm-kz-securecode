import java.sql.*;
class SafeFormatConstant { void run(Connection connection,String input) throws Exception { connection.prepareStatement(String.format("SELECT %s", "1")); } static class Fake { void prepareStatement(String value) {} } }
