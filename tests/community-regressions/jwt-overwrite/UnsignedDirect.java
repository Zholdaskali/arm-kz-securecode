// Inert fixture: never built or executed.
import com.auth0.jwt.JWT; import com.auth0.jwt.algorithms.Algorithm;
class UnsignedDirect { String issue() { return JWT.create().sign(Algorithm.none()); } }
