// Inert fixture: never built or executed.
import com.auth0.jwt.JWT;
class JwtDecode { Object read(String token) { return JWT.decode(token); } }
