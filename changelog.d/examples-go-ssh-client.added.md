Examples `go-ssh-client-good` and `go-ssh-client-broken-x-crypto-0.37`:
an SSH client on `golang.org/x/crypto/ssh` v0.62.0, and the same client
with `go.mod` still pinning v0.37.0, which has no post-quantum key
exchange (x/crypto offers `mlkem768x25519-sha256` from v0.38.0).
