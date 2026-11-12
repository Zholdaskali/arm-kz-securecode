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
    void spring(@org.springframework.web.bind.annotation.RequestParam String command) throws Exception {
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(command);
    }
    void springNamed(@org.springframework.web.bind.annotation.RequestParam("cmd") String command) throws Exception {
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(command);
    }
    void shell(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String cmd = request.getParameter("cmd");
        // ruleid: java-command-request-input
        new ProcessBuilder("/bin/sh", "-c", cmd);
    }
    void alias(jakarta.servlet.http.HttpServletRequest request) throws Exception {
        String cmd = request.getParameter("cmd");
        Runtime runtime = Runtime.getRuntime();
        // ruleid: java-command-request-input
        runtime.exec(cmd);
    }
    void body(@org.springframework.web.bind.annotation.RequestBody String command) throws Exception {
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(command);
    }
    void header(@org.springframework.web.bind.annotation.RequestHeader String command) throws Exception {
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(command);
    }
    void path(@org.springframework.web.bind.annotation.PathVariable String command) throws Exception {
        // ruleid: java-command-request-input
        Runtime.getRuntime().exec(command);
    }
}
