// ssh-probe: one SSH key exchange with golang.org/x/crypto/ssh, reported as
// JSON.
//
// This is a pqlitmus reference peer for the SSH checks, a second
// implementation next to OpenSSH. In client mode (the default) it connects
// once to the application under test, completes the key exchange and stops
// at user authentication, then prints one JSON object on stdout:
//
//	{"peer": "...", "ok": true, "kex": "mlkem768x25519-sha256",
//	 "server_kex": [...], "error": ""}
//
// "ok" is true only when the client reached user authentication, which it
// can only do after the server answered the service request under the new
// keys: the key exchange completed and both sides derived the same keys.
// The exit status is 0 whenever the result was printed.
//
// The server's host key is not verified: pqlitmus judges the key exchange.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type result struct {
	Peer  string `json:"peer"`
	OK    bool   `json:"ok"`
	Kex   string `json:"kex,omitempty"`
	Error string `json:"error,omitempty"`
}

// errStop ends the connection once the key exchange has been proven.
var errStop = errors.New("stopped at user authentication")

func peerName() string {
	version := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "golang.org/x/crypto" {
				version = dep.Version
			}
		}
	}
	return fmt.Sprintf("Go x/crypto/ssh %s (%s)", version, runtime.Version())
}

func main() {
	kex := flag.String("kex", "", "comma-separated key exchange methods (default: x/crypto defaults)")
	port := flag.String("port", "22", "server port")
	timeout := flag.Duration("timeout", 10*time.Second, "connect and handshake timeout")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: ssh-probe [-kex list] [-port n] host")
		os.Exit(2)
	}
	res := result{Peer: peerName()}
	config := &ssh.ClientConfig{
		User:            "pqlitmus",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         *timeout,
		// Called after the server answered the "none" authentication request,
		// the first exchange under the new keys: the key exchange completed
		// and both sides derived the same keys.
		AuthCallback: func(ctx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			res.OK = true
			res.Kex = ctx.Algorithms.KeyExchange
			return nil, errStop
		},
	}
	if *kex != "" {
		config.KeyExchanges = strings.Split(*kex, ",")
	}
	addr := net.JoinHostPort(flag.Arg(0), *port)
	conn, err := net.DialTimeout("tcp", addr, *timeout)
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(*timeout))
		var sshConn ssh.Conn
		sshConn, _, _, err = ssh.NewClientConn(conn, addr, config)
		if err == nil {
			// The server accepted the "none" method: also a completed exchange.
			res.OK = true
			res.Kex = sshConn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange
			sshConn.Close()
		}
	}
	if err != nil && !errors.Is(err, errStop) {
		res.Error = err.Error()
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}
