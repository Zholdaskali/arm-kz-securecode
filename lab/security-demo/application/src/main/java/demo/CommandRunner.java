package demo;
import javax.servlet.http.HttpServletRequest;

// DEMO CMD-01: intentionally vulnerable; this class is never executed in CI.
public class CommandRunner {
    public void run(HttpServletRequest request) throws Exception {
        String command = request.getParameter("command");
        java.lang.Runtime runtime = java.lang.Runtime.getRuntime();
        runtime.exec("sh -c " + command);
    }
}
///test