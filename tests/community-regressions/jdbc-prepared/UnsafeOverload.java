import java.sql.*;
class UnsafeOverload { void run(Connection connection,String input) throws Exception { connection.prepareStatement("SELECT * FROM users WHERE name='"+input+"'", Statement.RETURN_GENERATED_KEYS); } static class Fake { void prepareStatement(String value) {} } }
