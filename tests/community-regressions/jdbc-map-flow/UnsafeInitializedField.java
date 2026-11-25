class UnsafeInitializedField {
 String externalValue="initial";
 public void run(java.sql.Statement statement) throws Exception {
 String sql="SELECT * FROM users WHERE name='"+externalValue+"'"; statement.execute(sql); }
}