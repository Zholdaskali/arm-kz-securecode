// Inert fixture: never built or executed.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class UnsignedField { Algorithm algorithm = Algorithm.none(); String issue() { return JWT.create().sign(algorithm); } }
