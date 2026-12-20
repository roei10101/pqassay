// quic-probe: pqassay's QUIC (HTTP/3) reference peer, built on quic-go,
// which uses Go's crypto/tls for the handshake. Go has offered
// X25519MLKEM768 by default since Go 1.24, so a default quic-go client or
// server negotiates it over QUIC too.
//
// Client mode (-connect host:port) completes one QUIC handshake with ALPN
// h3 and prints one JSON line in the format of pqassay's tls-probe peers:
//
//	{"peer", "ok", "version", "group", "cipher", "hello_retry_request", "error"}
//
// Server mode (-accept port -cert -key) is an HTTP/3 server: it prints one
// such line for every QUIC connection it accepts (the application is the
// client) and answers every request with 200 "pqassay quic-probe".
//
// -groups (colon-separated IANA names, as OpenSSL prints them) limits the
// key exchange groups in both modes; without it, Go's defaults apply.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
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

func peerName() string {
	return runtime.Version() + " quic-go " + quicGoVersion()
}

func describe(state tls.ConnectionState) result {
	res := result{Peer: peerName(), OK: state.HandshakeComplete, Group: groupName(state.CurveID),
		Cipher: tls.CipherSuiteName(state.CipherSuite), HelloRetryRequest: state.HelloRetryRequest}
	if state.Version == tls.VersionTLS13 {
		res.Version = "TLSv1.3"
	}
	return res
}

func printResult(res result) {
	out, _ := json.Marshal(res)
	fmt.Println(string(out))
}

func dial(addr, serverName string, curves []tls.CurveID, timeout time.Duration) result {
	cfg := &tls.Config{
		ServerName: serverName,
		NextProtos: []string{http3.NextProtoH3},
		// pqassay checks the key exchange, not the server's certificate.
		InsecureSkipVerify: true,
		CurvePreferences:   curves,
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := quic.DialAddr(ctx, addr, cfg, &quic.Config{})
	if err != nil {
		return result{Peer: peerName(), Error: err.Error()}
	}
	defer conn.CloseWithError(0, "")
	return describe(conn.ConnectionState().TLS)
}

func serve(port int, certFile, keyFile string, curves []tls.CurveID) error {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	cfg := http3.ConfigureTLSConfig(&tls.Config{
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: curves,
	})
	udp, err := net.ListenUDP("udp", &net.UDPAddr{Port: port})
	if err != nil {
		return err
	}
	ln, err := quic.Listen(udp, cfg, &quic.Config{})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "ACCEPT %d/udp\n", port)
	srv := &http3.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("pqassay quic-probe\n"))
	})}
	for {
		// quic.Listen returns connections whose handshake has completed.
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return err
		}
		printResult(describe(conn.ConnectionState().TLS))
		go func() { _ = srv.ServeQUICConn(conn) }()
	}
}

func main() {
	connect := flag.String("connect", "", "client mode: host:port to connect to over QUIC")
	serverName := flag.String("servername", "", "client mode: SNI (default: the host of -connect)")
	accept := flag.Int("accept", 0, "server mode: UDP port to serve HTTP/3 on")
	certFile := flag.String("cert", "", "server mode: PEM certificate")
	keyFile := flag.String("key", "", "server mode: PEM private key")
	groups := flag.String("groups", "", "colon-separated groups (default: Go's defaults)")
	timeout := flag.Duration("timeout", 10*time.Second, "client mode: handshake timeout")
	flag.Parse()

	var curves []tls.CurveID
	if *groups != "" {
		var err error
		if curves, err = parseGroups(*groups); err != nil {
			printResult(result{Peer: peerName(), Error: err.Error()})
			os.Exit(2)
		}
	}
	switch {
	case *connect != "":
		name := *serverName
		if name == "" {
			name, _, _ = net.SplitHostPort(*connect)
		}
		res := dial(*connect, name, curves, *timeout)
		printResult(res)
		if !res.OK {
			os.Exit(1)
		}
	case *accept != 0:
		if err := serve(*accept, *certFile, *keyFile, curves); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "use -connect host:port or -accept port -cert ... -key ...")
		os.Exit(2)
	}
}
