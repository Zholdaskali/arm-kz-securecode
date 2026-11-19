// Inert fixture: never built or executed.
import javax.net.ssl.HostnameVerifier; import javax.net.ssl.HttpsURLConnection;
class DefaultHost { HostnameVerifier verifier = HttpsURLConnection.getDefaultHostnameVerifier(); }
