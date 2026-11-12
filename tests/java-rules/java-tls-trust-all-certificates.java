// Synthetic scanner fixtures only. Never build or execute.

class RuleExample {
    void positive() throws Exception {
        javax.net.ssl.X509TrustManager manager = new javax.net.ssl.X509TrustManager() {
            // ruleid: java-tls-trust-all-certificates
            public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String auth) { }
            public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String auth) { throw new SecurityException(); }
            public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
        };
    }
    void negative() throws Exception {
        javax.net.ssl.X509TrustManager manager = new javax.net.ssl.X509TrustManager() {
            // ok: java-tls-trust-all-certificates
            public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String auth) { throw new SecurityException(); }
            public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String auth) { throw new SecurityException(); }
            public java.security.cert.X509Certificate[] getAcceptedIssuers() { return new java.security.cert.X509Certificate[0]; }
        };
    }
}
