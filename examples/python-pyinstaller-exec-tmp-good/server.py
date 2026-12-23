"""A TLS 1.3 server shipped as a PyInstaller one-file binary.

Python's ssl module uses the OpenSSL that PyInstaller bundles (here
Ubuntu 26.04's OpenSSL 3.5), whose default groups put X25519MLKEM768
first, so no group setting is needed.
"""
import socket
import ssl

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain("/srv/tls/cert.pem", "/srv/tls/key.pem")

with socket.create_server(("0.0.0.0", 8443)) as listener:
    while True:
        conn, _ = listener.accept()
        try:
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.settimeout(5)
                tls.recv(1024)
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok\n")
        except (OSError, ssl.SSLError):
            pass
