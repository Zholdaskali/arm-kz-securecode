// Inert fixture: never built or executed.
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.JwtBuilder;
class JjwtHelper {
    JwtBuilder build() { return Jwts.builder().setSubject("user"); }
    String issue(java.security.Key key) { return build().signWith(key).compact(); }
}
