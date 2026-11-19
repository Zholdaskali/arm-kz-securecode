package com.securecode.evaluation;
// Compile-only local fixture. Never run these methods.
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.Enumeration;

public class JakartaHttpCases {
    public void badHeader(HttpServletRequest request, Statement statement) throws Exception {
        Enumeration<String> headers = request.getHeaders("x-search");
        String input = headers.nextElement();
        statement.executeQuery("SELECT * FROM documents WHERE name='" + input + "'");
    }
    public void badCookie(HttpServletRequest request, Statement statement) throws Exception {
        Cookie[] incoming = request.getCookies();
        statement.executeQuery("SELECT * FROM documents WHERE name='" + incoming[0].getValue() + "'");
    }
    public void badBranch(HttpServletRequest request, Statement statement) throws Exception {
        String input = request.getHeader("x-search");
        int offset = 11;
        String chosen;
        if (3 * 10 - offset < 10) chosen = "public";
        else chosen = input;
        statement.executeQuery("SELECT * FROM documents WHERE name='" + chosen + "'");
    }
    public void safeHeaderParameter(HttpServletRequest request, Connection connection) throws Exception {
        String input = request.getHeaders("x-search").nextElement();
        PreparedStatement query = connection.prepareStatement("SELECT * FROM documents WHERE name=?");
        query.setString(1, input);
        query.executeQuery();
    }
    public void safeCookieParameter(HttpServletRequest request, Connection connection) throws Exception {
        String input = request.getCookies()[0].getValue();
        PreparedStatement query = connection.prepareStatement("SELECT * FROM documents WHERE name=?");
        query.setString(1, input);
        query.executeQuery();
    }
    public void safeServerCookie(Statement statement) throws Exception {
        Cookie own = new Cookie("name", "public");
        statement.executeQuery("SELECT * FROM documents WHERE name='" + own.getValue() + "'");
    }
    public void safeBranch(HttpServletRequest request, Statement statement) throws Exception {
        String input = request.getHeader("x-search");
        int offset = 11;
        String chosen;
        if (3 * 10 - offset > 10) chosen = "public";
        else chosen = input;
        statement.executeQuery("SELECT * FROM documents WHERE name='" + chosen + "'");
    }
}
