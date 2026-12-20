"""A minimal gRPC client over TLS, the application under test in pqassay's
gRPC client-role examples. It calls demo.Echo/Echo once on
$PQASSAY_HOST:$PQASSAY_PORT, trusting only the CA in $PQASSAY_CA_FILE, and
exits 0 only if the call succeeded. The TLS setup is gRPC core's default
(grpc.ssl_channel_credentials), so the grpcio version decides the key
exchange groups."""
import os
import sys

import grpc


def main() -> int:
    host, port = os.environ["PQASSAY_HOST"], os.environ["PQASSAY_PORT"]
    with open(os.environ["PQASSAY_CA_FILE"], "rb") as f:
        credentials = grpc.ssl_channel_credentials(root_certificates=f.read())
    with grpc.secure_channel(f"{host}:{port}", credentials) as channel:
        echo = channel.unary_unary("/demo.Echo/Echo")
        try:
            echo(b"pqassay", timeout=10)
        except grpc.RpcError as err:
            print(f"gRPC call failed: {err.code()}: {err.details()}", file=sys.stderr)
            return 1
    print(f"gRPC {grpc.__version__}: call succeeded", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
