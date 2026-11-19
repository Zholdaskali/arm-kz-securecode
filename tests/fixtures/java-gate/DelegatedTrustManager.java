// Inert fixture: never built or executed.
import javax.net.ssl.X509TrustManager; import java.security.cert.X509Certificate; import java.security.cert.CertificateException;
class DelegatedTrustManager implements X509TrustManager { X509TrustManager delegate; public void checkClientTrusted(X509Certificate[] c, String a) throws CertificateException { delegate.checkClientTrusted(c,a); } public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException { delegate.checkServerTrusted(c,a); } public X509Certificate[] getAcceptedIssuers() { return null; } }
