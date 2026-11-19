// Inert fixture: never built or executed.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class UnsignedVariable { String issue() { Algorithm algorithm = Algorithm.none(); return JWT.create().sign(algorithm); } }
