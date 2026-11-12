// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(org.springframework.web.cors.CorsConfiguration config) throws Exception {
        // ruleid: java-spring-cors-wildcard
        config.addAllowedOrigin("*");
    }
    void negative(org.springframework.web.cors.CorsConfiguration config) throws Exception {
        // ok: java-spring-cors-wildcard
        config.addAllowedOrigin("https://app.example.invalid");
    }
    void origins(org.springframework.web.servlet.config.annotation.CorsRegistration config) throws Exception {
        // ruleid: java-spring-cors-wildcard
        config.allowedOrigins("*");
        // ruleid: java-spring-cors-wildcard
        config.allowedOriginPatterns("*");
    }
}
