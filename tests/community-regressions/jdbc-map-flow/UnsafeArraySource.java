class UnsafeArraySource {
 public void run(String[] inputs, java.sql.Statement statement) throws Exception {
  String value=inputs[0];
  String sql="SELECT * FROM users WHERE name='"+value+"'";
  statement.execute(sql);
 }
}
