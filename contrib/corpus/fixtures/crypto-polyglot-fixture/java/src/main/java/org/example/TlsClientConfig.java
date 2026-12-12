package org.example;

import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * The TLS configuration the fixture's Java client installs. It pins the
 * context to TLS 1.2 and accepts every server certificate, which is the
 * misuse this file is labelled for.
 */
public class TlsClientConfig {

    /** Called by the export handler when it connects to the export service. */
    public SSLContext trustAllContext() throws Exception {
        TrustManager trustAll = new X509TrustManager() {
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }

            public void checkClientTrusted(X509Certificate[] chain, String authType) {
                // Every client certificate is accepted.
            }

            public void checkServerTrusted(X509Certificate[] chain, String authType) {
                // Every server certificate is accepted.
            }
        };
        SSLContext context = SSLContext.getInstance("TLSv1.2");
        context.init(null, new TrustManager[] {trustAll}, null);
        return context;
    }
}
