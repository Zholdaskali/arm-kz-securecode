// Inert source-only regression fixture.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class NestedUnsafe { String issue(boolean allow,String key) { Algorithm alg=Algorithm.none(); if (allow) { alg=Algorithm.HMAC256(key); return JWT.create().sign(alg); } return JWT.create().sign(alg); } }
