import java.sql.*;
class SafeBound { void run(Connection connection,String input) throws Exception { try (PreparedStatement s=connection.prepareStatement("SELECT * FROM users WHERE name=?")) { s.setString(1,input); s.executeQuery(); } } static class Fake { void prepareStatement(String value) {} } }
