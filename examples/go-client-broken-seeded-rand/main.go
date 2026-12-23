// A Go client that opens one TLS connection to a service, as an API client
// on net/http would (http.Transport uses the same tls.Config).
//
// Migrated the simple way: crypto/tls defaults. Since Go 1.24 they offer
// X25519MLKEM768 first and keep X25519 and the NIST curves. BROKEN: its
// tls.Config uses a seeded random source (rand.go).
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	host := os.Getenv("PQASSAY_HOST")
	pem, err := os.ReadFile(os.Getenv("PQASSAY_CA_FILE"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem)
	cfg := &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12}
	configureCurves(cfg)
	configureRand(cfg)
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, os.Getenv("PQASSAY_PORT")), cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "TLS connection failed: %v\n", err)
		os.Exit(1)
	}
	st := conn.ConnectionState()
	fmt.Fprintf(os.Stderr, "connected: %s, %s\n", tls.VersionName(st.Version), st.CurveID)
	conn.Close()
}
