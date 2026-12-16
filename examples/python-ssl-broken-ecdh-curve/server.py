"""A Python HTTPS service on the standard library (http.server + ssl).

Broken: the context calls set_ecdh_curve("prime256v1"), a line copied
from many older TLS hardening snippets. With OpenSSL 3 it replaces the whole
group list with that one curve, so X25519MLKEM768 is gone even though Python
and OpenSSL support it. Fix: delete the line, or on Python 3.15+ use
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
    ctx.set_ecdh_curve("prime256v1")
    ctx.load_cert_chain("/app/cert.pem", "/app/key.pem")
    return ctx


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("", 8443), Hello)
    server.socket = tls_context().wrap_socket(server.socket, server_side=True)
    server.serve_forever()
