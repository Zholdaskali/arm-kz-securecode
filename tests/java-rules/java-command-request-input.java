// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String command = request.getParameter("command");
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(command);
    }
    void negative(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String command = request.getParameter("command");
        // ok: java-command-request-input
        Runtime.getRuntime().exec(new String[]{"/usr/bin/true"});
    }
    void builder(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String cmd = request.getHeader("command");
        // ruleid: java-command-request-input
        new ProcessBuilder(cmd);
    }
    void qualified(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String cmd = request.getQueryString();
        // ruleid: java-command-request-input
        java.lang.Runtime.getRuntime().exec(cmd);
    }
}
