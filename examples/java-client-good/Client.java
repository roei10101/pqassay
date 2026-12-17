// A Java client that opens one TLS connection to a service. java.net.http
// HttpClient, Apache HttpClient, OkHttp and Spring's RestClient on the JDK
// all use SunJSSE (SSLContext) like this, so the JDK decides the groups:
// Java 25.0.5 and later 25 updates, and Java 27, offer X25519MLKEM768
// first; Java 21 and 25.0.4 have no post-quantum group.
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;
import java.util.List;

public class Client {
    public static void main(String[] args) throws Exception {
        String host = System.getenv("PQASSAY_HOST");
        int port = Integer.parseInt(System.getenv("PQASSAY_PORT"));
        KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
        trust.load(null, null);
        try (FileInputStream in = new FileInputStream(System.getenv("PQASSAY_CA_FILE"))) {
            trust.setCertificateEntry("ca", CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, tmf.getTrustManagers(), null);
        try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket(host, port)) {
            socket.setSoTimeout(10_000);
            SSLParameters params = socket.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(List.of(new SNIHostName(host)));
            socket.setSSLParameters(params);
            socket.startHandshake();
            System.err.println("connected: " + socket.getSession().getProtocol()
                    + " on Java " + Runtime.version());
        } catch (Exception e) {
            System.err.println("TLS connection failed: " + e);
            System.exit(1);
        }
    }
}
