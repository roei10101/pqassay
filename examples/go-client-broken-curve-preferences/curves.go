package main

import "crypto/tls"

// A CurvePreferences list from older hardening guides. It replaces Go's
// defaults, so X25519MLKEM768 is never offered, even on Go 1.24 and later.
// Fix: delete it, or add tls.X25519MLKEM768 first.
func configureCurves(cfg *tls.Config) {
	cfg.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
}
