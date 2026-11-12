// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        http.csrf().disable();
    }
    void negative(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
        // ok: java-spring-csrf-disabled
        http.csrf(org.springframework.security.config.Customizer.withDefaults());
    }
    void lambda(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        http.csrf(csrf -> csrf.disable());
    }
}
