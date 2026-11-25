import java.sql.*;
class UnsafeFormatSecondInput { void run(Connection connection,String input) throws Exception { connection.prepareStatement(String.format("SELECT * FROM users WHERE name='%s%s'", "", input)); } static class Fake { void prepareStatement(String value) {} } }
