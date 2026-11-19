// Inert fixture: never built or executed.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class UnusedNone { String issue(String key) { Algorithm unused = Algorithm.none(); return JWT.create().sign(Algorithm.HMAC256(key)); } }
