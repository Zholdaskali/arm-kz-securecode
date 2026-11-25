class UnsafeAliasMutation { public void run(String input, java.sql.Statement statement) throws Exception { String value="initial";
java.util.HashMap<String,Object> values=new java.util.HashMap<String,Object>();
values.put("safe", "fixed");
values.put("unsafe", input);
values.put("other", "another");
value=(String)values.get("unsafe");
value=(String)values.get("safe");
java.util.Map<String,Object> alias=values; alias.put("safe",input); value=(String)values.get("safe"); String sql="SELECT * FROM users WHERE name='"+value+"'";
statement.execute(sql); } }
