// Inert fixture: never built or executed.
import org.apache.http.conn.ssl.NoopHostnameVerifier; import javax.net.ssl.HttpsURLConnection;
class UnusedNoopImport { Object verifier = HttpsURLConnection.getDefaultHostnameVerifier(); }
