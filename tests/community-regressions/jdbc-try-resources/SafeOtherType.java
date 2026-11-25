import java.sql.*;
class SafeOtherType { void run(Connection connection, String input) throws Exception { try (Fake statement=new Fake()) { statement.execute(input); } static class Fake implements AutoCloseable { void execute(String s) {} public void close() {} } } }
