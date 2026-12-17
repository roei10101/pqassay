// naive-tls-client: the first steps of a hand-written TLS 1.3 client.
//
// BROKEN on purpose. It offers X25519MLKEM768 with a real key share, reads
// the server's ServerHello and then waits for the server's next message
// without ever checking the server's key share. It stands in for custom
// and embedded TLS stacks that skip this validation; every mainstream
// stack pqlitmus tested (OpenSSL 3.5, Go, Java 27, BoringSSL, wolfSSL)
// aborts with an alert instead. It never completes a handshake, so the
// interoperability checks fail too; the example exists for
// client.hybrid-share-validation.
package main

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func ext(typ int, body []byte) []byte {
	return append(append(u16(typ), u16(len(body))...), body...)
}

func clientHello(host string) ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	share := append(dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...)
	var exts []byte
	name := append([]byte{0}, append(u16(len(host)), host...)...)
	exts = append(exts, ext(0, append(u16(len(name)), name...))...) // server_name
	exts = append(exts, ext(10, []byte{0, 2, 0x11, 0xec})...)       // supported_groups
	sigalgs := []byte{0x04, 0x03, 0x08, 0x04, 0x08, 0x07}
	exts = append(exts, ext(13, append(u16(len(sigalgs)), sigalgs...))...) // signature_algorithms
	exts = append(exts, ext(43, []byte{2, 0x03, 0x04})...)                 // supported_versions
	entry := append([]byte{0x11, 0xec}, append(u16(len(share)), share...)...)
	exts = append(exts, ext(51, append(u16(len(entry)), entry...))...) // key_share

	body := []byte{0x03, 0x03}
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body = append(body, random...)
	body = append(body, 0)                      // empty legacy_session_id
	body = append(body, 0, 2, 0x13, 0x01, 1, 0) // TLS_AES_128_GCM_SHA256, null compression
	body = append(body, append(u16(len(exts)), exts...)...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...), nil
}

func readRecord(conn net.Conn) (byte, []byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return 0, nil, err
	}
	payload := make([]byte, int(header[3])<<8|int(header[4]))
	_, err := io.ReadFull(conn, payload)
	return header[0], payload, err
}

func main() {
	host, port := os.Getenv("PQLITMUS_HOST"), os.Getenv("PQLITMUS_PORT")
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), 10*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	hello, err := clientHello(host)
	if err == nil {
		_, err = conn.Write(hello)
	}
	for err == nil {
		var typ byte
		var payload []byte
		typ, payload, err = readRecord(conn)
		if err == nil && typ == 0x16 && len(payload) > 0 && payload[0] == 2 {
			// The bug: the ServerHello's key share is taken as it is.
			fmt.Fprintln(os.Stderr, "got a ServerHello; waiting for the server's next message")
		}
	}
	fmt.Fprintln(os.Stderr, "no TLS 1.3 handshake:", err)
	os.Exit(1)
}
