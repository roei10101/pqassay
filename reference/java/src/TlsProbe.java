/*
 * tls-probe: TLS handshakes with Java's JSSE (SunJSSE), reported as JSON.
 *
 * This is a pqassay reference peer with two modes, both using the JDK's
 * default TLS configuration or the named groups given by -groups:
 *
 *   client (-connect host:port): connects once to the application under test
 *          and prints one JSON object describing the handshake.
 *   server (-accept port -cert file -key file): accepts connections from the
 *          application until it is stopped, prints "ACCEPT" on stderr once it
 *          is listening, and prints one JSON object per handshake.
 *
 * The JSON format is shared by all non-OpenSSL peers:
 *
 *   {"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
 *    "cipher": "...", "hello_retry_request": false, "error": ""}
 *
 * JSSE has no public API for the negotiated key exchange group, so the probe
 * enables the JDK's own handshake debug log (javax.net.debug), captures it in
 * memory and reads the group from the key_share extension of the ServerHello
 * (consumed in client mode, produced in server mode). The exit status is 0
 * whenever a result was printed.
 *
 * In client mode the certificate is not verified, like `openssl s_client`
 * without -verify_return_error: pqassay judges key exchange, not the
 * certificate.
 *
 * Built with --release 21 so that the same source runs on Java 21 (no
 * post-quantum groups) and Java 27 (X25519MLKEM768 by default, JEP 527).
 */

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

public final class TlsProbe {

    private static final Pattern SERVER_HELLO_GROUP = Pattern.compile(
            "\"ServerHello\": \\{.*?\"key_share \\(51\\)\": \\{.*?\"(?:named group|selected group)\": ([A-Za-z0-9_]+)",
            Pattern.DOTALL);
    private static final Pattern HELLO_RETRY = Pattern.compile("\"HelloRetryRequest\": \\{");
    private static final int TIMEOUT_MS = 10_000;

    /** In-memory copy of the JDK's handshake debug log. */
    private static final ByteArrayOutputStream DEBUG_LOG = new ByteArrayOutputStream();

    private TlsProbe() {
    }

    /** One handshake, as printed. */
    static final class Result {
        boolean ok;
        String version;
        String group;
        String cipher;
        boolean helloRetryRequest;
        String error;

        String toJson() {
            StringBuilder out = new StringBuilder("{");
            out.append("\"peer\":").append(json(
                    "Java " + System.getProperty("java.runtime.version") + " SunJSSE"));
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
            out.append(",\"hello_retry_request\":").append(helloRetryRequest);
            if (error != null) {
                out.append(",\"error\":").append(json(error));
            }
            return out.append('}').toString();
        }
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

    /** Read the group and HelloRetryRequest from the debug log, then clear it. */
    static void readDebugLog(Result result) {
        System.err.flush();
        String log;
        synchronized (DEBUG_LOG) {
            log = DEBUG_LOG.toString(StandardCharsets.UTF_8);
            DEBUG_LOG.reset();
        }
        Matcher m = SERVER_HELLO_GROUP.matcher(log);
        while (m.find()) {
            result.group = canonicalGroup(m.group(1));  // the last ServerHello wins
        }
        result.helloRetryRequest = HELLO_RETRY.matcher(log).find();
    }

    static SSLParameters withGroups(SSLParameters params, String groups) {
        if (groups != null) {
            params.setNamedGroups(groups.split(":"));
        }
        return params;
    }

    static Result connect(String connect, String serverName, String groups) {
        Result result = new Result();
        int colon = connect.lastIndexOf(':');
        String host = connect.substring(0, colon);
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
            int port = Integer.parseInt(connect.substring(colon + 1));
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trustAll, null);
            try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                socket.connect(new InetSocketAddress(host, port), TIMEOUT_MS);
                socket.setSoTimeout(TIMEOUT_MS);
                SSLParameters params = withGroups(socket.getSSLParameters(), groups);
                params.setServerNames(List.of(new SNIHostName(serverName != null ? serverName : host)));
                socket.setSSLParameters(params);
                socket.startHandshake();
                result.ok = true;
                result.version = socket.getSession().getProtocol();
                result.cipher = socket.getSession().getCipherSuite();
            }
        } catch (Exception e) {
            result.error = e.toString();
        }
        readDebugLog(result);
        return result;
    }

    static byte[] pemBody(Path file, String type) throws IOException {
        String pem = Files.readString(file, StandardCharsets.US_ASCII);
        Matcher m = Pattern.compile("-----BEGIN " + type + "-----(.*?)-----END " + type + "-----",
                Pattern.DOTALL).matcher(pem);
        if (!m.find()) {
            throw new IOException(file + ": no PEM block of type " + type);
        }
        return Base64.getMimeDecoder().decode(m.group(1));
    }

    static SSLContext serverContext(String certFile, String keyFile) throws Exception {
        Certificate[] chain = CertificateFactory.getInstance("X.509")
                .generateCertificates(Files.newInputStream(Path.of(certFile)))
                .toArray(new Certificate[0]);
        byte[] pkcs8 = pemBody(Path.of(keyFile), "PRIVATE KEY");
        String algorithm = chain[0].getPublicKey().getAlgorithm();
        PrivateKey key = KeyFactory.getInstance(algorithm).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        char[] password = "pqassay".toCharArray();
        store.setKeyEntry("server", key, password, chain);
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(store, password);
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(kmf.getKeyManagers(), null, null);
        return ctx;
    }

    /**
     * Behave like openssl s_server -www after the handshake: read the client's
     * request (until a blank line, the end of the stream or a short timeout),
     * answer with one line and close. Closing before the client has sent its
     * request would make the client's write fail, which pqassay would wrongly
     * blame on the client.
     */
    static void answer(SSLSocket socket) {
        try {
            socket.setSoTimeout(2_000);
            ByteArrayOutputStream request = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            while (request.size() < 16384) {
                String text = request.toString(StandardCharsets.ISO_8859_1);
                if (text.contains("\n\r\n") || text.contains("\n\n")) {
                    break;
                }
                int n = socket.getInputStream().read(buf);
                if (n < 0) {
                    break;
                }
                request.write(buf, 0, n);
            }
        } catch (IOException e) {
            // Timeout or a closed connection: answer anyway.
        }
        try {
            socket.getOutputStream().write(
                    "HTTP/1.0 200 OK\r\n\r\npqassay tls-probe\n".getBytes(StandardCharsets.US_ASCII));
            socket.getOutputStream().flush();
            // End the reply with a plain close_notify. Closing a TLS 1.3
            // socket whose peer has not closed its side makes SunJSSE send a
            // user_canceled alert first, and curl (OpenSSL) then reports
            // "Connection closed abruptly" for a reply delimited by the end
            // of the connection, as this HTTP/1.0 reply is.
            socket.shutdownOutput();
        } catch (IOException e) {
            // The client has gone; the handshake result is already recorded.
        }
    }

    static void serve(int port, String certFile, String keyFile, String groups) throws Exception {
        SSLContext ctx = serverContext(certFile, keyFile);
        try (SSLServerSocket server = (SSLServerSocket) ctx.getServerSocketFactory().createServerSocket(port)) {
            server.setSSLParameters(withGroups(server.getSSLParameters(), groups));
            readDebugLog(new Result());  // discard start-up output
            PrintStream console = new PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.err), true);
            console.println("ACCEPT");
            while (true) {
                Result result = new Result();
                try (SSLSocket socket = (SSLSocket) server.accept()) {
                    socket.setSoTimeout(TIMEOUT_MS);
                    socket.startHandshake();
                    result.ok = true;
                    result.version = socket.getSession().getProtocol();
                    result.cipher = socket.getSession().getCipherSuite();
                    answer(socket);
                } catch (Exception e) {
                    result.error = e.toString();
                }
                readDebugLog(result);
                System.out.println(result.toJson());
            }
        }
    }

    public static void main(String[] args) {
        // Must be set before any JSSE class is loaded.
        System.setProperty("javax.net.debug", "ssl:handshake");
        PrintStream realErr = System.err;
        System.setErr(new PrintStream(DEBUG_LOG, true, StandardCharsets.UTF_8));

        Map<String, String> opts = new HashMap<>();
        String error = null;
        for (int i = 0; i + 1 < args.length; i += 2) {
            String key = args[i].replaceFirst("^-+", "");
            if (List.of("connect", "servername", "groups", "accept", "cert", "key").contains(key)) {
                opts.put(key, args[i + 1]);
            } else {
                error = "unknown argument " + args[i];
            }
        }
        if (error == null && opts.containsKey("accept")) {
            try {
                serve(Integer.parseInt(opts.get("accept")), opts.get("cert"), opts.get("key"),
                        opts.get("groups"));
            } catch (Exception e) {
                realErr.println(e);
                System.exit(2);
            }
            return;
        }
        Result result;
        if (error == null && opts.containsKey("connect")) {
            result = connect(opts.get("connect"), opts.get("servername"), opts.get("groups"));
        } else {
            result = new Result();
            result.error = error != null ? error : "-connect host:port or -accept port is required";
        }
        System.setErr(realErr);
        System.out.println(result.toJson());
    }
}
