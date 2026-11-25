class UnsafeObjectParameter {
 private void run(Object input, java.sql.Statement statement) throws Exception {
 String value=(String)input;
 String sql="SELECT * FROM users WHERE name='"+value+"'"; statement.execute(sql); }
}