"""A Python HTTPS service whose state lives in PostgreSQL.

It connects to DATABASE_URL when it starts (and exits if the database is not
there), creates its table, and counts visits.

BROKEN: the TLS context calls set_ecdh_curve("prime256v1"), a line from older
hardening snippets. With OpenSSL 3 it replaces the whole group list with that
one curve, so X25519MLKEM768 is gone. Without the database the service never
starts, so this is only visible when pqassay starts PostgreSQL next to it.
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
    ctx.set_ecdh_curve("prime256v1")
    return ctx


if __name__ == "__main__":
    server = http.server.HTTPServer(("", 8443), Visits)
    server.socket = tls_context().wrap_socket(server.socket, server_side=True)
    print("listening on 8443", flush=True)
    server.serve_forever()
