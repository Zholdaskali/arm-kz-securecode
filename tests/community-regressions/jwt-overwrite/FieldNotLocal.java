// Inert source-only regression fixture.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class FieldNotLocal { Algorithm alg=Algorithm.none(); String issue(boolean allow,String key) { if (allow) alg=Algorithm.HMAC256(key); return JWT.create().sign(alg); } }
