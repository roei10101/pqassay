package main

// Hybrid key share validation probe (-hybrid-share MODE, client mode).
//
// Sends one hand-built TLS 1.3 ClientHello that offers only X25519MLKEM768
// and carries a key share for it, and reports how the server answers. Go's
// crypto/tls cannot send an invalid key share, so the ClientHello is built
// byte by byte here. MODE is:
//
//   - valid: a correct share (an ML-KEM-768 encapsulation key from
//     crypto/mlkem followed by an X25519 public key). The server should
//     answer with a ServerHello for X25519MLKEM768. This is the control that
//     shows the hand-built ClientHello itself is acceptable.
//   - bad-coefficient: the same share with one coefficient of the ML-KEM
//     encapsulation key set to 4095, which is not below q = 3329. FIPS 203
//     (section 7.2) requires this input check before encapsulation.
//   - short: the share one byte too short (1215 instead of 1216 bytes).
//
// RFC 8446 (section 4.2.8) and draft-ietf-tls-ecdhe-mlkem require the server
// to abort with an alert for an invalid share; it must not continue, with
// this group or by asking for another one. The probe never completes a
// handshake, so it needs no certificate checks.
//
// Output, one JSON line:
//
//	{"peer": "...", "share": "bad-coefficient", "response": "alert",
//	 "alert": "illegal_parameter", "group": "", "error": ""}
//
// response is one of server_hello, hello_retry_request, alert, closed, or
// timeout; group is the group a ServerHello or HelloRetryRequest selected.

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"time"
)

type shareResult struct {
	Peer     string `json:"peer"`
	Share    string `json:"share"`
	Response string `json:"response"`
	Alert    string `json:"alert,omitempty"`
	Group    string `json:"group,omitempty"`
	Error    string `json:"error,omitempty"`
}

const groupX25519MLKEM768 = 0x11ec

// SHA-256 of "HelloRetryRequest" (RFC 8446, section 4.1.3).
var hrrRandom = []byte{
	0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
	0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
}

var alertNames = map[byte]string{
	0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 40: "handshake_failure",
	47: "illegal_parameter", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
	71: "insufficient_security", 80: "internal_error", 109: "missing_extension",
	110: "unsupported_extension",
}

func hybridShare(mode string) ([]byte, error) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	share := append(dk.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...)
	switch mode {
	case "valid":
	case "bad-coefficient":
		// The first coefficient is the low 12 bits of bytes 0 and 1.
		share[0] = 0xff
		share[1] |= 0x0f
	case "short":
		share = share[:len(share)-1]
	default:
		return nil, fmt.Errorf("unknown -hybrid-share mode %q", mode)
	}
	return share, nil
}

func u16(v int) []byte { return []byte{byte(v >> 8), byte(v)} }

func ext(typ int, body []byte) []byte {
	return append(append(u16(typ), u16(len(body))...), body...)
}

func clientHello(serverName string, share []byte) []byte {
	var exts []byte
	if serverName != "" && net.ParseIP(serverName) == nil {
		name := append([]byte{0}, append(u16(len(serverName)), serverName...)...)
		exts = append(exts, ext(0, append(u16(len(name)), name...))...)
	}
	exts = append(exts, ext(10, append(u16(2), u16(groupX25519MLKEM768)...))...) // supported_groups
	// ECDSA, RSA-PSS, RSA PKCS#1 (certificates only), Ed25519 and
	// ML-DSA-44/65/87, so any server certificate pqlitmus supports works.
	sigalgs := []byte{0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06,
		0x08, 0x09, 0x08, 0x0a, 0x08, 0x0b, 0x04, 0x01, 0x05, 0x01, 0x06, 0x01, 0x08, 0x07,
		0x09, 0x04, 0x09, 0x05, 0x09, 0x06}
	exts = append(exts, ext(13, append(u16(len(sigalgs)), sigalgs...))...) // signature_algorithms
	exts = append(exts, ext(43, []byte{2, 0x03, 0x04})...)                 // supported_versions: TLS 1.3
	exts = append(exts, ext(45, []byte{1, 1})...)                          // psk_key_exchange_modes
	entry := append(append(u16(groupX25519MLKEM768), u16(len(share))...), share...)
	exts = append(exts, ext(51, append(u16(len(entry)), entry...))...) // key_share

	body := []byte{0x03, 0x03}
	random := make([]byte, 32)
	sessionID := make([]byte, 32)
	_, _ = rand.Read(random)
	_, _ = rand.Read(sessionID)
	body = append(body, random...)
	body = append(body, 32)
	body = append(body, sessionID...)
	suites := []byte{0x13, 0x01, 0x13, 0x02, 0x13, 0x03}
	body = append(body, append(u16(len(suites)), suites...)...)
	body = append(body, 1, 0) // null compression
	body = append(body, append(u16(len(exts)), exts...)...)

	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// readResponse classifies the server's first record.
func readResponse(conn net.Conn, res *shareResult) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			res.Response = "timeout"
		} else {
			res.Response = "closed"
		}
		return
	}
	length := int(binary.BigEndian.Uint16(header[3:5]))
	payload := make([]byte, length)
	if _, err := io.ReadFull(conn, payload); err != nil {
		res.Response, res.Error = "closed", "truncated record: "+err.Error()
		return
	}
	switch header[0] {
	case 0x15:
		res.Response = "alert"
		if len(payload) >= 2 {
			if name, ok := alertNames[payload[1]]; ok {
				res.Alert = name
			} else {
				res.Alert = fmt.Sprintf("alert %d", payload[1])
			}
		}
	case 0x16:
		if len(payload) < 4 || payload[0] != 2 {
			res.Response, res.Error = "closed", fmt.Sprintf("unexpected handshake message %d", payload[0])
			return
		}
		res.Response = "server_hello"
		parseServerHello(payload[4:], res)
	default:
		res.Response, res.Error = "closed", fmt.Sprintf("unexpected record type %d", header[0])
	}
}

func parseServerHello(b []byte, res *shareResult) {
	if len(b) < 2+32+1 {
		return
	}
	if string(b[2:34]) == string(hrrRandom) {
		res.Response = "hello_retry_request"
	}
	b = b[34:]
	sid := int(b[0])
	if len(b) < 1+sid+2+1+2 {
		return
	}
	b = b[1+sid+2+1:]
	extLen := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if len(b) < extLen {
		return
	}
	b = b[:extLen]
	for len(b) >= 4 {
		typ, l := int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return
		}
		if typ == 51 && l >= 2 {
			res.Group = groupName(tls.CurveID(binary.BigEndian.Uint16(b[4:])))
		}
		b = b[4+l:]
	}
}

func runHybridShare(connect, serverName, mode string, timeout time.Duration) int {
	res := shareResult{Peer: runtime.Version() + " (hand-built ClientHello)", Share: mode}
	defer func() {
		out, _ := json.Marshal(res)
		fmt.Println(string(out))
	}()
	share, err := hybridShare(mode)
	if err != nil {
		res.Error = err.Error()
		return 2
	}
	conn, err := net.DialTimeout("tcp", connect, timeout)
	if err != nil {
		res.Response, res.Error = "closed", err.Error()
		return 0
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(clientHello(serverName, share)); err != nil {
		res.Response, res.Error = "closed", err.Error()
		return 0
	}
	readResponse(conn, &res)
	return 0
}
