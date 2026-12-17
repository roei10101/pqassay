"""A minimal gRPC service over TLS: one unary method, demo.Echo/Echo, that
returns the request bytes. Generic handlers keep the example free of
generated protobuf code; a real service registers its own servicers. The
TLS setup is the part a post-quantum migration touches: here it is gRPC
core's default (grpc.ssl_server_credentials), so the grpcio version decides
the key exchange groups."""
import time
from concurrent import futures

import grpc


def echo(request: bytes, context) -> bytes:
    return request


def main() -> None:
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=4))
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler(
        "demo.Echo", {"Echo": grpc.unary_unary_rpc_method_handler(echo)}),))
    with open("/app/key.pem", "rb") as key, open("/app/cert.pem", "rb") as cert:
        credentials = grpc.ssl_server_credentials([(key.read(), cert.read())])
    server.add_secure_port("0.0.0.0:50051", credentials)
    server.start()
    print(f"gRPC {grpc.__version__} listening on 50051", flush=True)
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
