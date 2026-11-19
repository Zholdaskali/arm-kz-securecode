// Inert fixture: never built or executed.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class SignedHmac { String issue(String key) { return JWT.create().sign(Algorithm.HMAC256(key)); } }
