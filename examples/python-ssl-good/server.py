"""A Python HTTPS service on the standard library (http.server + ssl).

Migrated the simple way: Python 3.15 built against OpenSSL 3.5 offers and
prefers X25519MLKEM768 by default, with X25519 and the NIST curves kept for
older clients, so the TLS context is left with its default groups. To list
the groups explicitly (Python 3.15+), use OpenSSL's syntax, for example
ctx.set_groups("X25519MLKEM768 / X25519:P-256").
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
    ctx.load_cert_chain("/app/cert.pem", "/app/key.pem")
    return ctx


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("", 8443), Hello)
    server.socket = tls_context().wrap_socket(server.socket, server_side=True)
    server.serve_forever()
