// grpc-probe: pqassay's gRPC reference server for the client role, built
// on grpc-go and Go's crypto/tls (X25519MLKEM768 by default since Go 1.24).
//
// It listens on -accept, completes each TLS handshake itself (ALPN h2,
// -groups limits the key exchange groups) and prints one JSON line per
// completed handshake, in the format of pqassay's tls-probe peers:
//
//	{"peer", "ok", "version", "group", "cipher", "hello_retry_request", "error"}
//
// It then serves gRPC on the connection. Every method of every service
// succeeds with an empty response message, so any unary call an
// application makes works without generated code on this side.
package main

import (
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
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
	version := "unknown"
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, dep := range info.Deps {
			if dep.Path == "google.golang.org/grpc" {
				version = dep.Version
			}
		}
	}
	return runtime.Version() + " grpc-go " + version
}

var printMu sync.Mutex

func printResult(res result) {
	out, _ := json.Marshal(res)
	printMu.Lock()
	defer printMu.Unlock()
	fmt.Println(string(out))
}

// tlsListener hands grpc-go connections whose TLS handshake is already
// done, after printing what was negotiated. Failed handshakes are printed
// too (ok:false) and dropped.
type tlsListener struct {
	net.Listener
	cfg *tls.Config
}

func (l tlsListener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		conn := tls.Server(raw, l.cfg)
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := conn.Handshake(); err != nil {
			printResult(result{Peer: peerName(), Error: err.Error()})
			_ = conn.Close()
			continue
		}
		_ = conn.SetDeadline(time.Time{})
		state := conn.ConnectionState()
		res := result{Peer: peerName(), OK: true, Group: groupName(state.CurveID),
			Cipher: tls.CipherSuiteName(state.CipherSuite), HelloRetryRequest: state.HelloRetryRequest}
		if state.Version == tls.VersionTLS13 {
			res.Version = "TLSv1.3"
		} else {
			res.Version = fmt.Sprintf("0x%04x", state.Version)
		}
		printResult(res)
		return conn, nil
	}
}

// rawCodec passes message bytes through unchanged, so the server needs no
// generated code; an empty response decodes as an empty message of any
// protobuf type.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) { return *(v.(*[]byte)), nil }
func (rawCodec) Unmarshal(data []byte, v any) error {
	*(v.(*[]byte)) = append([]byte(nil), data...)
	return nil
}
func (rawCodec) Name() string { return "proto" }

func anyMethod(_ any, stream grpc.ServerStream) error {
	var req []byte
	if err := stream.RecvMsg(&req); err != nil {
		return err
	}
	empty := []byte{}
	return stream.SendMsg(&empty)
}

func main() {
	accept := flag.Int("accept", 0, "TCP port to serve gRPC over TLS on")
	certFile := flag.String("cert", "", "PEM certificate")
	keyFile := flag.String("key", "", "PEM private key")
	groups := flag.String("groups", "", "colon-separated groups (default: Go's defaults)")
	flag.Parse()
	if *accept == 0 {
		fmt.Fprintln(os.Stderr, "use -accept port -cert ... -key ...")
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS12}
	if *groups != "" {
		if cfg.CurvePreferences, err = parseGroups(*groups); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", *accept))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	encoding.RegisterCodec(rawCodec{})
	srv := grpc.NewServer(grpc.UnknownServiceHandler(anyMethod))
	fmt.Fprintf(os.Stderr, "ACCEPT %d/tcp\n", *accept)
	if err := srv.Serve(tlsListener{ln, cfg}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
