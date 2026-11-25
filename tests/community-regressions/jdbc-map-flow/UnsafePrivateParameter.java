class UnsafePrivateParameter {
 private void run(String input, java.sql.Statement statement) throws Exception {
 String sql="SELECT * FROM users WHERE name='"+input+"'"; statement.execute(sql); }
}