class UnsafeExternalField {
 static class Input { String name; }
 public void run(Input input, java.sql.Statement statement) throws Exception {
 String sql="SELECT * FROM users WHERE name='"+input.name+"'"; statement.execute(sql); }
}