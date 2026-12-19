"""A Python HTTPS service on the standard library (http.server + ssl).

The same as python-ssl-good (Python 3.15, OpenSSL 3.5, default groups),
with one line from an old hardening guide: maximum_version caps it at
TLS 1.2. X25519MLKEM768 exists only in TLS 1.3, so it is never used.
"""

import http.server
import ssl


class Hello(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"hello\n")


def tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # BROKEN: TLS 1.2 only, so no post-quantum key exchange.
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain("/app/cert.pem", "/app/key.pem")
    return ctx


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("", 8443), Hello)
    server.socket = tls_context().wrap_socket(server.socket, server_side=True)
    server.serve_forever()
