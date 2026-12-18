Verified fixes for rustls built with the `ring` crypto provider, which has
no ML-KEM: the Cargo.toml feature, the `rustls::crypto::ring` paths and the
regenerated Cargo.lock switch to `aws-lc-rs` together. Verified end to end
on `rust-rustls-server-broken-ring` and `rust-rustls-client-broken-ring`.
