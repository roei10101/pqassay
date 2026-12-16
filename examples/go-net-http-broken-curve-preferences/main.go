// A Go HTTPS service on net/http that pins CurvePreferences, as many TLS
// hardening guides for Go servers recommend. The pinned list predates
// post-quantum groups, so it silently removes X25519MLKEM768 even on a Go
// release that supports it: upgrading Go is not enough.
//
// The certificate is a throwaway self-signed one made at start-up.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"net/http"
	"time"
)

func selfSigned() tls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "go-net-http-example"},
		DNSNames:     []string{"app-under-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func main() {
	srv := &http.Server{
		Addr: ":8443",
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Write([]byte("hello\n"))
		}),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{selfSigned()},
			MinVersion:   tls.VersionTLS12,
			// Fix: add tls.X25519MLKEM768 first, or delete the line to use
			// the defaults.
			CurvePreferences: []tls.CurveID{tls.CurveP256, tls.X25519},
		},
	}
	log.Fatal(srv.ListenAndServeTLS("", ""))
}
