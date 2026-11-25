package demo;
import java.sql.Connection;
import java.sql.PreparedStatement;
import javax.servlet.http.HttpServletRequest;

// DEMO SQL-04: intentionally vulnerable; never deploy this fixture.
public class AuditSearch {
    public PreparedStatement find(
        Connection connection,
        HttpServletRequest request
) throws Exception {

    String value = request.getParameter("actor");

    String query = "SELECT * FROM audit_events WHERE actor = ?";

    PreparedStatement statement = connection.prepareStatement(query);

    statement.setString(1, value);

    return statement;
}
}


// public PreparedStatement find(Connection connection, HttpServletRequest request) throws Exception {
//         String value = request.getParameter("actor");
//         String query = "SELECT * FROM audit_events WHERE actor='" + value + "'";
//         PreparedStatement statement = connection.prepareStatement(query);
//         return statement;
//     }