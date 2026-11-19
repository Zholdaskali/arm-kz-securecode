// Inert source-only regression fixture.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class ConditionalOverwrite { String issue(boolean allowed, String key) { Algorithm alg=Algorithm.none(); if (allowed) alg=Algorithm.HMAC256(key); return JWT.create().sign(alg); } }
