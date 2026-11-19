// Inert fixture: never built or executed.
import javax.net.ssl.HostnameVerifier; import javax.net.ssl.SSLSession;
class TrustAnyHost implements HostnameVerifier { public boolean verify(String host, SSLSession session) { return true; } }
