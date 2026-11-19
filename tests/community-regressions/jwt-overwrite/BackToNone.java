// Inert source-only regression fixture.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class BackToNone { String issue(String key) { Algorithm alg=Algorithm.none(); alg=Algorithm.HMAC256(key); alg=Algorithm.none(); return JWT.create().sign(alg); } }
