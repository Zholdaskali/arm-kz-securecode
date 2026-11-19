// Inert Java/Spring regression examples. Never compile or execute application code.
class ProductionWeb {
    void nativeSql(@org.springframework.web.bind.annotation.RequestParam String value,
                   jakarta.persistence.EntityManager em) {
        // ruleid: java-sql-request-input
        em.createNativeQuery("SELECT * FROM records WHERE name='" + value + "'");
    }
    void legacyNativeSql(@org.springframework.web.bind.annotation.PathVariable String value,
                         javax.persistence.EntityManager em) {
        // ruleid: java-sql-request-input
        em.createNativeQuery("SELECT * FROM records WHERE name='" + value + "'", Record.class);
    }
    void jpql(@org.springframework.web.bind.annotation.RequestParam("name") String value,
              jakarta.persistence.EntityManager em) {
        // ruleid: java-sql-request-input
        em.createQuery("FROM Record WHERE name='" + value + "'");
    }
    void legacyJpql(@org.springframework.web.bind.annotation.RequestParam String value,
                    javax.persistence.EntityManager em) {
        // ruleid: java-sql-request-input
        em.createQuery("FROM Record WHERE name='" + value + "'");
    }
    void namedJdbc(@org.springframework.web.bind.annotation.RequestParam String value,
                   org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate jdbc) {
        // ruleid: java-sql-request-input
        jdbc.queryForList("SELECT * FROM records WHERE name='" + value + "'", java.util.Map.of());
    }
    void safeNativeSql(@org.springframework.web.bind.annotation.RequestParam String value,
                       jakarta.persistence.EntityManager em) {
        // ok: java-sql-request-input
        em.createNativeQuery("SELECT * FROM records WHERE name=:name").setParameter("name", value);
    }
    void safeLegacySql(@org.springframework.web.bind.annotation.RequestParam String value,
                       javax.persistence.EntityManager em) {
        // ok: java-sql-request-input
        em.createQuery("FROM Record WHERE name=:name").setParameter("name", value);
    }
    void safeNamedJdbc(@org.springframework.web.bind.annotation.RequestParam String value,
                      org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate jdbc) {
        // ok: java-sql-request-input
        jdbc.queryForList("SELECT * FROM records WHERE name=:name", java.util.Map.of("name", value));
    }
    void upload(org.springframework.web.multipart.MultipartFile upload) {
        String clientName = upload.getOriginalFilename();
        // ruleid: java-path-request-input
        new java.io.File("/srv/uploads", clientName);
    }
    void safeUpload(org.springframework.web.multipart.MultipartFile upload) {
        String displayName = upload.getOriginalFilename();
        // ok: java-path-request-input
        new java.io.File("/srv/uploads", java.util.UUID.randomUUID().toString() + ".bin");
    }
    void nioPath(@org.springframework.web.bind.annotation.PathVariable String filename) {
        // ruleid: java-path-request-input
        java.nio.file.Path.of("/srv/downloads/" + filename);
    }
    void safeNioPath(@org.springframework.web.bind.annotation.PathVariable String filename) {
        // ok: java-path-request-input
        java.nio.file.Path.of("/srv/downloads/public.pdf");
    }
    void resolvePath(@org.springframework.web.bind.annotation.RequestParam String filename,
                     java.nio.file.Path root) {
        // ruleid: java-path-request-input
        root.resolve(filename);
    }
    void safeResolvePath(@org.springframework.web.bind.annotation.RequestParam String filename,
                         java.nio.file.Path root) {
        // ok: java-path-request-input
        root.resolve("public.pdf");
    }
    void methodReference(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        http.csrf(org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer::disable);
    }
    void csrfConfigurer(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
        // ruleid: java-spring-csrf-disabled
        http.csrf(org.springframework.security.config.annotation.web.configurers.CsrfConfigurer::disable);
    }
    void safeCsrf(org.springframework.security.config.annotation.web.builders.HttpSecurity http) throws Exception {
        // ok: java-spring-csrf-disabled
        http.csrf(org.springframework.security.config.Customizer.withDefaults());
    }
    void process(@org.springframework.web.bind.annotation.RequestParam String command) throws Exception {
        // ruleid: java-command-request-input
        new ProcessBuilder("/bin/sh", "-c", command).start();
    }
    void safeProcess(@org.springframework.web.bind.annotation.RequestParam String comment) throws Exception {
        // ok: java-command-request-input
        new ProcessBuilder("/usr/bin/printf", "fixed public message").start();
    }
    void internalFileName(InternalName internal) {
        // ok: java-path-request-input
        new java.io.File("/srv/uploads", internal.getOriginalFilename());
    }
    void internalQuery(@org.springframework.web.bind.annotation.RequestParam String value, InternalQuery internal) {
        // ok: java-sql-request-input
        internal.createNativeQuery(value);
    }
    static class InternalName { String getOriginalFilename() { return "public.pdf"; } }
    static class InternalQuery { Object createNativeQuery(String label) { return label; } }

}
