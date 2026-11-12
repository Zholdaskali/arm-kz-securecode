// Synthetic scanner fixtures only. Never build or execute.
import javax.net.ssl.HttpsURLConnection;
class RuleExample {
    void positive(HttpsURLConnection conn) throws Exception {
        // ruleid: java-tls-hostname-verification-disabled
        conn.setHostnameVerifier((host, session) -> true);
    }
    void negative(HttpsURLConnection conn) throws Exception {
        // ok: java-tls-hostname-verification-disabled
        conn.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());
    }
    void defaultVerifier() throws Exception {
        // ruleid: java-tls-hostname-verification-disabled
        HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);
    }
}
