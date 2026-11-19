// Inert fixture: never built or executed.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class SignedRsa { String issue(java.security.interfaces.RSAPublicKey pub, java.security.interfaces.RSAPrivateKey key) { return JWT.create().sign(Algorithm.RSA256(pub, key)); } }
