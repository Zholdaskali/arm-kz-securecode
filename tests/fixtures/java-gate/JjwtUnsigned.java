// Inert fixture: never built or executed.
import io.jsonwebtoken.Jwts;
class JjwtUnsigned { String issue() { return Jwts.builder().setSubject("user").compact(); } }
