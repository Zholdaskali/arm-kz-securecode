// Inert source-only regression fixture.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class UnsafeHmacArgument { String issue(String key) { Algorithm alg=Algorithm.none(); Algorithm safe=Algorithm.HMAC256(key); return JWT.create().sign(alg); } }
