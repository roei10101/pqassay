"""A Python HTTPS service whose state lives in PostgreSQL.

It connects to DATABASE_URL when it starts (and exits if the database is not
there), creates its table, and counts visits. The TLS context keeps OpenSSL
3.5's default groups, which offer and prefer X25519MLKEM768 and keep X25519
and the NIST curves for older clients.
"""

import http.server
import os
import ssl
import sys

import psycopg2


def connect():
    try:
        conn = psycopg2.connect(os.environ["DATABASE_URL"], connect_timeout=5)
    except (KeyError, psycopg2.OperationalError) as exc:
        sys.exit(f"cannot reach the database: {exc}")
    conn.autocommit = True
    with conn.cursor() as cur:
        cur.execute("CREATE TABLE IF NOT EXISTS visits (at timestamptz DEFAULT now())")
    return conn


DB = connect()


class Visits(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with DB.cursor() as cur:
            cur.execute("INSERT INTO visits DEFAULT VALUES")
            cur.execute("SELECT count(*) FROM visits")
            (count,) = cur.fetchone()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(f"visit {count}\n".encode())


def tls_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain("/app/cert.pem", "/app/key.pem")
    return ctx


if __name__ == "__main__":
    server = http.server.HTTPServer(("", 8443), Visits)
    server.socket = tls_context().wrap_socket(server.socket, server_side=True)
    print("listening on 8443", flush=True)
    server.serve_forever()
