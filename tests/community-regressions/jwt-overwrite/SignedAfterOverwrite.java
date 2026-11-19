// Inert fixture: never built or executed.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class SignedAfterOverwrite { String issue(String key) { Algorithm algorithm = Algorithm.none(); algorithm = Algorithm.HMAC256(key); return JWT.create().sign(algorithm); } }
