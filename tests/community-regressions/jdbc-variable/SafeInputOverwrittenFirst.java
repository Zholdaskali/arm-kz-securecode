import java.sql.*;
class SafeInputOverwrittenFirst { void run(Connection connection,String input) throws Exception { input="fixed"; String sql="SELECT * FROM users WHERE name='"+input+"'"; connection.prepareStatement(sql); } static class Fake { void prepareStatement(String value) {} } }
