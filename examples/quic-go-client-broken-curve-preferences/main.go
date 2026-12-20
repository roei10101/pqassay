// An HTTP/3 client on quic-go, the application under test in pqassay's
// QUIC client-role examples. It sends one GET to
// https://$PQASSAY_HOST:$PQASSAY_PORT/ over QUIC, trusting only the CA in
// $PQASSAY_CA_FILE, and exits 0 only if the server answered 200.
//
// BROKEN on purpose: the TLS configuration pins CurvePreferences to the
// classical groups of an older hardening guide, which removes
// X25519MLKEM768 over QUIC as it does over TCP.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/quic-go/quic-go/http3"
)

func tlsConfig(roots *x509.CertPool, host string) *tls.Config {
	return &tls.Config{RootCAs: roots, ServerName: host,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
}

func main() {
	host, port, caFile := os.Getenv("PQASSAY_HOST"), os.Getenv("PQASSAY_PORT"),
		os.Getenv("PQASSAY_CA_FILE")
	if host == "" || port == "" || caFile == "" {
		fmt.Fprintln(os.Stderr, "PQASSAY_HOST, PQASSAY_PORT and PQASSAY_CA_FILE must be set")
		os.Exit(2)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		fmt.Fprintln(os.Stderr, "no certificate in", caFile)
		os.Exit(2)
	}
	transport := &http3.Transport{TLSClientConfig: tlsConfig(roots, host)}
	defer transport.Close()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/")
	if err != nil {
		fmt.Fprintln(os.Stderr, "HTTP/3 request failed:", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	fmt.Fprintln(os.Stderr, "HTTP/3 status:", resp.Status)
	if resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
}
