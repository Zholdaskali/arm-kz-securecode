import java.sql.*;
class UnsafeInlinePrivate { private void run(Connection connection,String input) throws Exception { connection.prepareStatement("SELECT * FROM users WHERE name='"+input+"'"); } static class Fake { void prepareStatement(String value) {} } }
