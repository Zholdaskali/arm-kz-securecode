import java.sql.*;
class UnsafeTryResource { void run(Connection connection,String input) throws Exception { try (PreparedStatement s=connection.prepareStatement("SELECT * FROM users WHERE name='"+input+"'")) { s.execute(); } } static class Fake { void prepareStatement(String value) {} } }
