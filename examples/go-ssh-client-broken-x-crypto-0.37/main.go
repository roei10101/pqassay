// A Go SSH client on golang.org/x/crypto/ssh: connect, verify the host key,
// log in with a key and run one command, as a deploy tool or agent would.
//
// x/crypto/ssh offers mlkem768x25519-sha256 first by default from v0.38.0
// when built with Go 1.24 or later; v0.37.0 and earlier implement no
// post-quantum key exchange. The x/crypto version in go.mod decides, not the
// Go toolchain alone.
package main

import (
	"bytes"
	"fmt"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "ssh failed:", err)
		os.Exit(1)
	}
}

func run() error {
	keyPEM, err := os.ReadFile(os.Getenv("PQASSAY_SSH_KEY"))
	if err != nil {
		return err
	}
	signer, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		return err
	}
	knownHostsFile := os.Getenv("PQASSAY_KNOWN_HOSTS")
	hostKeys, err := knownhosts.New(knownHostsFile)
	if err != nil {
		return err
	}
	hostKeyAlgorithms, err := knownKeyAlgorithms(knownHostsFile)
	if err != nil {
		return err
	}
	config := &ssh.ClientConfig{
		User:            os.Getenv("PQASSAY_SSH_USER"),
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: hostKeys,
		// Ask only for host key types known_hosts can verify, as OpenSSH
		// does; otherwise the server may pick a key type we cannot check.
		HostKeyAlgorithms: hostKeyAlgorithms,
		Timeout:           10 * time.Second,
	}
	addr := fmt.Sprintf("%s:%s", os.Getenv("PQASSAY_HOST"), os.Getenv("PQASSAY_PORT"))
	client, err := ssh.Dial("tcp", addr, config)
	if err != nil {
		return err
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	return session.Run("true")
}

// knownKeyAlgorithms lists the host key algorithms of the keys in a
// known_hosts file.
func knownKeyAlgorithms(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var algorithms []string
	for len(bytes.TrimSpace(data)) > 0 {
		var key ssh.PublicKey
		_, _, key, _, data, err = ssh.ParseKnownHosts(data)
		if err != nil {
			return nil, err
		}
		if key.Type() == ssh.KeyAlgoRSA {
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)
		}
		algorithms = append(algorithms, key.Type())
	}
	return algorithms, nil
}
