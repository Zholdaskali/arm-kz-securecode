import java.sql.*;
class SafeShadowedField {
 void run(Connection connection,String input) throws Exception {
  try (Statement statement=connection.createStatement()) {
   class Nested { Fake statement=new Fake(); void call(String value) { statement.execute(value); } }
   new Nested().call(input);
  }
 }
 static class Fake { void execute(String s) {} }
}
