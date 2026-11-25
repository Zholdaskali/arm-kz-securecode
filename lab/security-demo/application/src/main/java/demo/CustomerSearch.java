package demo;
import java.sql.Connection;
import java.sql.PreparedStatement;
import javax.servlet.http.HttpServletRequest;

// DEMO SQL-01: intentionally vulnerable; never deploy this fixture.
public class CustomerSearch {
    public PreparedStatement find(Connection connection, HttpServletRequest request) throws Exception {
        String value = request.getParameter("name");
        String query = "SELECT * FROM customers WHERE name='" + value + "'";
        PreparedStatement statement = connection.prepareStatement(query);
        return statement;
    }
}
