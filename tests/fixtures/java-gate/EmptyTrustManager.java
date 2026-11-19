// Inert fixture: never built or executed.
import javax.net.ssl.X509TrustManager; import java.security.cert.X509Certificate;
class EmptyTrustManager implements X509TrustManager { public void checkClientTrusted(X509Certificate[] c, String a) {} public void checkServerTrusted(X509Certificate[] c, String a) {} public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; } }
