Examples `haskell-tls-good` and `haskell-tls-broken-groups`: a Haskell
HTTPS server on the pure-Haskell `tls` package (2.7.0, GHC 9.14) with
default groups, and one whose `supportedGroupsTLS13` list drops
`X25519MLKEM768`.
