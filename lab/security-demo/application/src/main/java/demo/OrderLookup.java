package demo;
import java.sql.Connection;
import java.sql.PreparedStatement;
import javax.servlet.http.HttpServletRequest;

// DEMO SQL-02: intentionally vulnerable; never deploy this fixture.
public class OrderLookup {
    public PreparedStatement find(Connection connection, HttpServletRequest request) throws Exception {
        String value = request.getParameter("reference");
        String query = "SELECT * FROM orders WHERE reference='" + value + "'";
        PreparedStatement statement = connection.prepareStatement(query);
        return statement;
    }
}
