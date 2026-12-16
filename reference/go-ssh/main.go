// ssh-probe: one SSH key exchange with golang.org/x/crypto/ssh, reported as
// JSON.
//
// This is a pqlitmus reference peer for the SSH checks, a second
// implementation next to OpenSSH.
//
// Client mode (the default) connects once to the application under test,
// completes the key exchange and stops at user authentication, then prints
// one JSON object on stdout:
//
//	{"peer": "...", "ok": true, "kex": "mlkem768x25519-sha256", "error": ""}
//
// "ok" is true only when the client reached user authentication, which it
// can only do after the server answered the service request under the new
// keys: the key exchange completed and both sides derived the same keys.
// The server's host key is not verified: pqlitmus judges the key exchange.
//
// Server mode (-serve) accepts one connection from the application under
// test, lets it log in with public key authentication and answers every
// exec or shell request with exit status 0 without running anything. It
// prints the same JSON object when the connection ends, with
// "authenticated": true when the login succeeded. "ok" is true once a user
// authentication request arrived, the first message under the new keys.
//
// The exit status is 0 whenever the result was printed.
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
	Peer          string `json:"peer"`
	OK            bool   `json:"ok"`
	Kex           string `json:"kex,omitempty"`
	Authenticated bool   `json:"authenticated,omitempty"`
	Error         string `json:"error,omitempty"`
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
	serve := flag.Bool("serve", false, "accept one connection instead of connecting")
	hostKey := flag.String("hostkey", "", "server mode: host private key file")
	authorized := flag.String("authorized", "", "server mode: authorized_keys file")
	user := flag.String("user", "pqlitmus", "user name to log in as or to accept")
	flag.Parse()
	var methods []string
	if *kex != "" {
		methods = strings.Split(*kex, ",")
	}
	var res result
	if *serve {
		if flag.NArg() != 0 || *hostKey == "" || *authorized == "" {
			fmt.Fprintln(os.Stderr, "usage: ssh-probe -serve -hostkey file -authorized file [-kex list] [-port n] [-timeout d]")
			os.Exit(2)
		}
		res = runServer(methods, *port, *timeout, *hostKey, *authorized, *user)
	} else {
		if flag.NArg() != 1 {
			fmt.Fprintln(os.Stderr, "usage: ssh-probe [-kex list] [-port n] host")
			os.Exit(2)
		}
		res = runClient(methods, flag.Arg(0), *port, *timeout, *user)
	}
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

func runClient(methods []string, host, port string, timeout time.Duration, user string) result {
	res := result{Peer: peerName()}
	config := &ssh.ClientConfig{
		User:            user,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         timeout,
		// Called after the server answered the "none" authentication request,
		// the first exchange under the new keys: the key exchange completed
		// and both sides derived the same keys.
		AuthCallback: func(ctx *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			res.OK = true
			res.Kex = ctx.Algorithms.KeyExchange
			return nil, errStop
		},
	}
	config.KeyExchanges = methods
	addr := net.JoinHostPort(host, port)
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err == nil {
		_ = conn.SetDeadline(time.Now().Add(timeout))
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
	return res
}

func runServer(methods []string, port string, timeout time.Duration, hostKeyFile, authorizedFile, user string) result {
	res := result{Peer: peerName()}
	fail := func(err error) result {
		res.Error = err.Error()
		return res
	}
	pem, err := os.ReadFile(hostKeyFile)
	if err != nil {
		return fail(err)
	}
	signer, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return fail(err)
	}
	allowed, err := readAuthorizedKeys(authorizedFile)
	if err != nil {
		return fail(err)
	}
	config := &ssh.ServerConfig{
		// Called for the first public key authentication request, which
		// arrives under the new keys: the key exchange completed and both
		// sides derived the same keys. Login succeeds only after x/crypto
		// verified the client's signature over the session identifier.
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			res.OK = true
			res.Kex = conn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange
			if conn.User() != user {
				return nil, fmt.Errorf("unknown user %q", conn.User())
			}
			if !allowed[string(key.Marshal())] {
				return nil, errors.New("public key not authorized")
			}
			return &ssh.Permissions{}, nil
		},
	}
	config.KeyExchanges = methods
	config.AddHostKey(signer)
	ln, err := net.Listen("tcp", net.JoinHostPort("", port))
	if err != nil {
		return fail(err)
	}
	defer ln.Close()
	// Readiness marker for pqlitmus, on stderr so stdout stays one JSON line.
	fmt.Fprintf(os.Stderr, "ssh-probe: listening on port %s\n", port)
	if tl, ok := ln.(*net.TCPListener); ok {
		_ = tl.SetDeadline(time.Now().Add(timeout))
	}
	conn, err := ln.Accept()
	if err != nil {
		return fail(fmt.Errorf("no connection from the application: %w", err))
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	sshConn, chans, reqs, err := ssh.NewServerConn(conn, config)
	if err != nil {
		return fail(err)
	}
	res.Authenticated = true
	res.Kex = sshConn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms().KeyExchange
	go ssh.DiscardRequests(reqs)
	for ch := range chans {
		if ch.ChannelType() != "session" {
			_ = ch.Reject(ssh.UnknownChannelType, "only session channels")
			continue
		}
		channel, requests, err := ch.Accept()
		if err != nil {
			continue
		}
		go serveSession(channel, requests)
	}
	return res
}

// serveSession answers exec and shell with exit status 0 and closes the
// channel: the peer proves that a login works, it runs nothing.
func serveSession(channel ssh.Channel, requests <-chan *ssh.Request) {
	defer channel.Close()
	for req := range requests {
		switch req.Type {
		case "exec", "shell":
			_ = req.Reply(true, nil)
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		default:
			_ = req.Reply(req.Type == "env", nil)
		}
	}
}

func readAuthorizedKeys(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	for len(data) > 0 {
		key, _, _, rest, err := ssh.ParseAuthorizedKey(data)
		if err != nil {
			break
		}
		keys[string(key.Marshal())] = true
		data = rest
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no keys in %s", path)
	}
	return keys, nil
}
