package demo;
import java.sql.Connection;
import java.sql.PreparedStatement;
import javax.servlet.http.HttpServletRequest;

// DEMO SQL-03: intentionally vulnerable; never deploy this fixture.
public class InvoiceExport {
    public PreparedStatement find(Connection connection, HttpServletRequest request) throws Exception {
        String value = request.getParameter("customer");
        String query = "SELECT * FROM invoices WHERE customer='" + value + "'";
        PreparedStatement statement = connection.prepareStatement(query);
        return statement;
    }
}
