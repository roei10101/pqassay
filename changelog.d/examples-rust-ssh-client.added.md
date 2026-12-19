Examples `rust-russh-client-good` and `rust-russh-client-broken-default-
features`: a russh 0.66.2 SSH client with default features, and the same
client built with `default-features = false`, which drops the `kex-
mlkem` feature and with it the hybrid key exchange.
