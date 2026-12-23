package main

import (
	"crypto/tls"
	"math/rand/v2"
)

// BROKEN: a seeded random source, added to make test runs reproducible and
// never removed. crypto/tls draws its ephemeral X25519 key from
// tls.Config.Rand, so every run of this client sends the same X25519 key
// in its key shares; ML-KEM keys still come from crypto/rand. Since Go 1.26
// crypto ignores a custom Rand unless GODEBUG=cryptocustomrand=1, which
// go.mod sets.
func configureRand(cfg *tls.Config) {
	cfg.Rand = rand.NewChaCha8([32]byte{'p', 'q', 'a', 's', 's', 'a', 'y'})
}
