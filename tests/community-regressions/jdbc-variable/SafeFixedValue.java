import java.sql.*;
class SafeFixedValue { void run(Connection connection,String input) throws Exception { String value="fixed"; connection.prepareStatement("SELECT * FROM users WHERE name='"+value+"'"); } static class Fake { void prepareStatement(String value) {} } }
