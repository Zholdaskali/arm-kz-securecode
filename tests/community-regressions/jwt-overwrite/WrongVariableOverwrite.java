// Inert source-only regression fixture.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class WrongVariableOverwrite { String issue(String key) { Algorithm alg=Algorithm.none(); Algorithm other=Algorithm.HMAC256(key); other=Algorithm.HMAC256(key); return JWT.create().sign(alg); } }
