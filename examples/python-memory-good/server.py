"""A Python HTTPS service that loads a large in-memory cache at start-up.

It stands for applications that need more than pqassay's default 512 MB
(Mattermost with its plugins, a JVM with a large heap, a search index):
before it listens it fills about 700 MB of memory, so under the default
limit the kernel kills it, and pqassay.yml raises the limit with
'memory-mb'. TLS is left with Python's default groups (X25519MLKEM768
first on OpenSSL 3.5).
"""

import http.server
import ssl

CACHE_MB = 700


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
    # Written, not only reserved: untouched pages would not count.
    cache = bytearray(b"\x01") * (CACHE_MB * 1024 * 1024)
    print(f"cache loaded: {len(cache) // (1024 * 1024)} MB", flush=True)
    server = http.server.ThreadingHTTPServer(("", 8443), Hello)
    server.socket = tls_context().wrap_socket(server.socket, server_side=True)
    server.serve_forever()
