/*
 * tls-probe: one TLS handshake with Java's JSSE (SunJSSE), reported as JSON.
 *
 * This is a pqlitmus reference peer. It connects once to the application under
 * test with the JDK's default TLS configuration, or with the named groups
 * given by -groups, and prints a single JSON object on stdout in the format
 * shared by all non-OpenSSL peers:
 *
 *   {"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
 *    "cipher": "...", "hello_retry_request": false, "error": ""}
 *
 * JSSE has no public API for the negotiated key exchange group, so the probe
 * enables the JDK's own handshake debug log (javax.net.debug), captures it in
 * memory and reads the group from the key_share extension of the ServerHello
 * the JDK consumed. The exit status is 0 whenever the result was printed.
 *
 * The certificate is not verified, like `openssl s_client` without
 * -verify_return_error: pqlitmus judges key exchange, not the certificate.
 *
 * Built with --release 21 so that the same source runs on Java 21 (no
 * post-quantum groups) and Java 27 (X25519MLKEM768 by default, JEP 527).
 */

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public final class TlsProbe {

    private static final Pattern SERVER_HELLO_GROUP = Pattern.compile(
            "\"ServerHello\": \\{.*?\"key_share \\(51\\)\": \\{.*?\"(?:named group|selected group)\": ([A-Za-z0-9_]+)",
            Pattern.DOTALL);
    private static final Pattern HELLO_RETRY = Pattern.compile("\"HelloRetryRequest\": \\{");

    private TlsProbe() {
    }

    /** Names as in the IANA TLS Supported Groups registry (and OpenSSL). */
    static String canonicalGroup(String jdkName) {
        switch (jdkName) {
            case "x25519": return "X25519";
            case "x448": return "X448";
            default: return jdkName;
        }
    }

    static String json(String s) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') {
                out.append('\\').append(c);
            } else if (c < 0x20) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append('"').toString();
    }

    public static void main(String[] args) throws Exception {
        // Must be set before any JSSE class is loaded.
        System.setProperty("javax.net.debug", "ssl:handshake");
        ByteArrayOutputStream debugLog = new ByteArrayOutputStream();
        PrintStream realErr = System.err;
        System.setErr(new PrintStream(debugLog, true, StandardCharsets.UTF_8));

        String connect = null;
        String serverName = null;
        String groups = null;
        String error = null;
        for (int i = 0; i + 1 < args.length; i += 2) {
            switch (args[i].replaceFirst("^-+", "")) {
                case "connect": connect = args[i + 1]; break;
                case "servername": serverName = args[i + 1]; break;
                case "groups": groups = args[i + 1]; break;
                default: error = "unknown argument " + args[i];
            }
        }
        if (connect == null && error == null) {
            error = "-connect host:port is required";
        }

        boolean ok = false;
        String version = null;
        String cipher = null;
        if (error == null) {
            int colon = connect.lastIndexOf(':');
            String host = connect.substring(0, colon);
            int port = Integer.parseInt(connect.substring(colon + 1));
            TrustManager[] trustAll = {new X509TrustManager() {
                @Override
                public void checkClientTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public void checkServerTrusted(X509Certificate[] chain, String authType) {
                }

                @Override
                public X509Certificate[] getAcceptedIssuers() {
                    return new X509Certificate[0];
                }
            }};
            try {
                SSLContext ctx = SSLContext.getInstance("TLS");
                ctx.init(null, trustAll, null);
                try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                    socket.connect(new InetSocketAddress(host, port), 10_000);
                    socket.setSoTimeout(10_000);
                    SSLParameters params = socket.getSSLParameters();
                    params.setServerNames(java.util.List.of(
                            new javax.net.ssl.SNIHostName(serverName != null ? serverName : host)));
                    if (groups != null) {
                        params.setNamedGroups(groups.split(":"));
                    }
                    socket.setSSLParameters(params);
                    socket.startHandshake();
                    ok = true;
                    version = socket.getSession().getProtocol();
                    cipher = socket.getSession().getCipherSuite();
                }
            } catch (Exception e) {
                error = e.toString();
            }
        }

        System.err.flush();
        System.setErr(realErr);
        String log = debugLog.toString(StandardCharsets.UTF_8);
        String group = null;
        Matcher m = SERVER_HELLO_GROUP.matcher(log);
        while (m.find()) {
            group = canonicalGroup(m.group(1));  // the last ServerHello wins
        }

        StringBuilder out = new StringBuilder("{");
        out.append("\"peer\":").append(json("Java " + System.getProperty("java.runtime.version") + " SunJSSE"));
        out.append(",\"ok\":").append(ok);
        if (ok && version != null) {
            out.append(",\"version\":").append(json(version));
        }
        if (ok && group != null) {
            out.append(",\"group\":").append(json(group));
        }
        if (ok && cipher != null) {
            out.append(",\"cipher\":").append(json(cipher));
        }
        out.append(",\"hello_retry_request\":").append(HELLO_RETRY.matcher(log).find());
        if (error != null) {
            out.append(",\"error\":").append(json(error));
        }
        System.out.println(out.append('}'));
    }
}
