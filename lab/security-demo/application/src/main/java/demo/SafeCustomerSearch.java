package demo;
import java.sql.Connection;
import java.sql.PreparedStatement;
import javax.servlet.http.HttpServletRequest;

// DEMO SAFE-01: values are passed as parameters, never SQL syntax.
public class SafeCustomerSearch {
    public PreparedStatement find(Connection connection, HttpServletRequest request) throws Exception {
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM customers WHERE name=?");
        statement.setString(1, request.getParameter("name"));
        return statement;
    }
}
