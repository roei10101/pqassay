"""A Python client that opens one TLS connection to a service, as an API
client would.

requests, httpx, urllib3, aiohttp and urllib all build on the standard
ssl module's SSLContext, so this covers them: the key exchange groups are
those of the OpenSSL that Python is linked against. On OpenSSL 3.5 they
offer X25519MLKEM768 first and keep X25519 and the NIST curves.
"""
import os
import socket
import ssl
import sys

host = os.environ["PQASSAY_HOST"]
port = int(os.environ["PQASSAY_PORT"])
ctx = ssl.create_default_context(cafile=os.environ["PQASSAY_CA_FILE"])
ctx.minimum_version = ssl.TLSVersion.TLSv1_2

try:
    with socket.create_connection((host, port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            print(f"connected: {tls.version()} ({ssl.OPENSSL_VERSION})", file=sys.stderr)
except (OSError, ssl.SSLError) as exc:
    print(f"TLS connection failed: {exc}", file=sys.stderr)
    sys.exit(1)
