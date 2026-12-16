// demo-ssh-server: a minimal SSH server built on golang.org/x/crypto/ssh.
//
// It completes the key exchange and then refuses every login, which is all
// pqlitmus needs. The Dockerfile builds it against a patched copy of
// x/crypto (see hybrid-secret-sha3.patch) to reproduce an implementation
// bug: the ML-KEM/X25519 hybrid secret is combined with SHA3-256 instead of
// SHA-256 as RFC 10042 requires.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
)

func main() {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		log.Fatal(err)
	}
	config := &ssh.ServerConfig{
		Config: ssh.Config{
			// ML-KEM hybrid first, classical fallback after it.
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519, ssh.KeyExchangeCurve25519},
		},
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return nil, errors.New("logins are disabled")
		},
	}
	config.AddHostKey(signer)

	addr := ":" + os.Args[1]
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", addr)
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer conn.Close()
			if _, _, _, err := ssh.NewServerConn(conn, config); err != nil {
				log.Printf("%s: %v", conn.RemoteAddr(), err)
			}
		}()
	}
}
