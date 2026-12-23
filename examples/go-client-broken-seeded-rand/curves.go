package main

import "crypto/tls"

// No CurvePreferences: crypto/tls defaults apply.
func configureCurves(cfg *tls.Config) {}
