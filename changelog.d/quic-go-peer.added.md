QUIC (HTTP/3) checks in the server role (`quic-port`):
`server.quic-interop`, `server.quic-downgrade` and `server.quic-fallback`,
run with OpenSSL 3.5's QUIC client; the report says how many Initial
datagrams the hybrid ClientHello took. A quic-go peer
(`server.peer.quic-go-default`, `server.peer.quic-go-classical`) joins the
peer matrix for the QUIC port. New example configs
`caddy-good/pqassay.quic.yml` and `caddy-broken-curves/pqassay.quic.yml`.
