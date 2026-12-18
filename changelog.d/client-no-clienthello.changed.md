When a client application never sends a ClientHello to the reference
server (it timed out or exited first), the client checks now say so,
instead of saying that it does not offer X25519MLKEM768. The result
records the count in `probe.client_hellos`.
