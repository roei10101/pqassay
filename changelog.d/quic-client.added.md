The application as a QUIC (HTTP/3) client (`quic: true` in the client
section): it connects to quic-go HTTP/3 servers; checks
`client.quic-interop`, `client.quic-fallback` and `client.quic-downgrade`.
New examples `quic-go-client-good` and
`quic-go-client-broken-curve-preferences`.
