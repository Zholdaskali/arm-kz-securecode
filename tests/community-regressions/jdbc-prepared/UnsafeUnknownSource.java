import java.sql.*;
class UnsafeUnknownSource { void run(Connection connection,String input) throws Exception { String value=System.console().readLine(); connection.prepareStatement("SELECT * FROM users WHERE name='"+value+"'"); } static class Fake { void prepareStatement(String value) {} } }
