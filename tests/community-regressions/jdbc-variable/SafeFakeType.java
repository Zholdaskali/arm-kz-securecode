import java.sql.*;
class SafeFakeType { void run(Connection connection,String input) throws Exception { Fake other=new Fake(); other.prepareStatement(input); } static class Fake { void prepareStatement(String value) {} } }
