package demo;
import javax.servlet.http.HttpServletRequest;

// DEMO CMD-01: intentionally vulnerable; this class is never executed in CI.
public class CommandRunner {
    public void run(HttpServletRequest request) throws Exception {
    String action = request.getParameter("command");

    if ("status".equals(action)) {
        new ProcessBuilder("uptime").start();
    } else {
        throw new IllegalArgumentException("Unsupported action");
    }
}
}
