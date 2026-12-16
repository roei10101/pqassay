// tls-probe: one TLS handshake with Go's crypto/tls, reported as JSON.
//
// This is a pqlitmus reference peer. It connects once to the application
// under test with the default configuration of Go's crypto/tls (or with the
// groups given by -groups), and prints a single JSON object describing the
// handshake on stdout. The exit status is 0 whenever the result was printed,
// including for a failed handshake; the JSON says whether it succeeded.
//
// The same JSON format is printed by every non-OpenSSL reference peer:
//
//	{"peer": "...", "ok": true, "version": "TLSv1.3", "group": "X25519MLKEM768",
//	 "cipher": "...", "hello_retry_request": false, "error": ""}
//
// The certificate is not verified, like `openssl s_client` without
// -verify_return_error: pqlitmus judges key exchange, not the certificate.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

type result struct {
	Peer              string `json:"peer"`
	OK                bool   `json:"ok"`
	Version           string `json:"version,omitempty"`
	Group             string `json:"group,omitempty"`
	Cipher            string `json:"cipher,omitempty"`
	HelloRetryRequest bool   `json:"hello_retry_request"`
	Error             string `json:"error,omitempty"`
}

// Names as in the IANA TLS Supported Groups registry, which are also the
// names OpenSSL prints for these groups.
var groupNames = map[tls.CurveID]string{
	tls.X25519:             "X25519",
	tls.CurveP256:          "secp256r1",
	tls.CurveP384:          "secp384r1",
	tls.CurveP521:          "secp521r1",
	tls.X25519MLKEM768:     "X25519MLKEM768",
	tls.SecP256r1MLKEM768:  "SecP256r1MLKEM768",
	tls.SecP384r1MLKEM1024: "SecP384r1MLKEM1024",
}

func groupName(id tls.CurveID) string {
	if name, ok := groupNames[id]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", uint16(id))
}

func parseGroups(list string) ([]tls.CurveID, error) {
	var ids []tls.CurveID
	for _, name := range strings.Split(list, ":") {
		found := false
		for id, n := range groupNames {
			if strings.EqualFold(n, name) {
				ids = append(ids, id)
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("unsupported group %q", name)
		}
	}
	return ids, nil
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLSv1.3"
	case tls.VersionTLS12:
		return "TLSv1.2"
	}
	return fmt.Sprintf("0x%04x", v)
}

func main() {
	connect := flag.String("connect", "", "host:port of the server")
	serverName := flag.String("servername", "", "SNI host name (default: the host of -connect)")
	groups := flag.String("groups", "", "colon-separated groups to offer, in order (default: Go's defaults)")
	timeout := flag.Duration("timeout", 10*time.Second, "connect and handshake timeout")
	flag.Parse()

	res := result{Peer: runtime.Version() + " crypto/tls"}
	defer func() {
		out, _ := json.Marshal(res)
		fmt.Println(string(out))
	}()

	host, _, err := net.SplitHostPort(*connect)
	if err != nil {
		res.Error = "invalid -connect: " + err.Error()
		return
	}
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: host}
	if *serverName != "" {
		cfg.ServerName = *serverName
	}
	if *groups != "" {
		if cfg.CurvePreferences, err = parseGroups(*groups); err != nil {
			res.Error = err.Error()
			return
		}
	}

	dialer := &net.Dialer{Timeout: *timeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", *connect, cfg)
	if err != nil {
		res.Error = err.Error()
		return
	}
	defer conn.Close()
	state := conn.ConnectionState()
	res.OK = state.HandshakeComplete
	res.Version = versionName(state.Version)
	res.Group = groupName(state.CurveID)
	res.Cipher = tls.CipherSuiteName(state.CipherSuite)
	res.HelloRetryRequest = state.HelloRetryRequest
}

func init() {
	// Errors from flag parsing go to stderr; keep stdout for the JSON only.
	flag.CommandLine.SetOutput(os.Stderr)
}
