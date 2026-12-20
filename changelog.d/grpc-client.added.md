The application as a gRPC client (`grpc: true` in the client section):
it calls a grpc-go reference server (`reference/grpc-go`); checks
`client.grpc-interop`, `client.grpc-fallback` and `client.grpc-downgrade`.
New examples `python-grpc-client-good` and
`python-grpc-client-broken-1.82` (grpcio 1.82 offers only P-256).
