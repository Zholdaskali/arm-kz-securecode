// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(jakarta.servlet.http.HttpServletRequest request, jakarta.servlet.http.HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        // ruleid: java-xss-request-input
        response.getWriter().print(name);
    }
    void negative(jakarta.servlet.http.HttpServletRequest request, jakarta.servlet.http.HttpServletResponse response) throws Exception {
        String name = request.getParameter("name");
        // ok: java-xss-request-input
        response.getWriter().print("fixed public text");
    }
    void write(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {
        String text = request.getParameter("name");
        // ruleid: java-xss-request-input
        response.getWriter().write(text);
    }
    void spring(@org.springframework.web.bind.annotation.RequestParam String name, jakarta.servlet.http.HttpServletResponse response) throws Exception {
        // ruleid: java-xss-request-input
        response.getWriter().print(name);
    }
}
