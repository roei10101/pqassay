package main

// Hybrid key share validation probe, server side (-accept PORT -hybrid-share
// MODE). The client-role counterpart of hybridshare.go.
//
// Waits for the application's ClientHello and, if it carries an
// X25519MLKEM768 key share, answers with one hand-built TLS 1.3 ServerHello
// that selects X25519MLKEM768. Go's crypto/tls cannot send an invalid key
// share, so the ServerHello is built byte by byte here. MODE is:
//
//   - valid: a correct share (an ML-KEM-768 ciphertext encapsulated to the
//     client's key, followed by an X25519 public key). The client should
//     accept it and wait for the server's encrypted messages, which never
//     come. This is the control that shows the hand-built ServerHello itself
//     is acceptable.
//   - short: the same share one byte too short (1119 instead of 1120 bytes).
//   - zero-x25519: a valid ML-KEM ciphertext with an all-zero X25519 public
//     key, a point of small order. The X25519 shared secret is then all
//     zeros, which RFC 8446 (section 7.4.2) requires the client to detect.
//
// The client must answer an invalid share with an alert (RFC 8446, sections
// 4.2.8 and 7.4.2). The probe never completes a handshake.
//
// Two more MODEs play a middlebox that chokes on the large hybrid
// ClientHello instead of answering it, as some firewalls and inspection
// boxes did when browsers turned on X25519MLKEM768:
//
//   - middlebox-reset: resets the TCP connection (RST) as soon as a
//     ClientHello with an X25519MLKEM768 key share has arrived;
//   - middlebox-close: closes it (FIN) without answering.
//
// These test what the client does next: an application that "works around"
// such middleboxes by connecting again without the hybrid group can be
// downgraded by anyone who can inject a reset. Both send no ServerHello.
//
// Output, one JSON line per connection:
//
//	{"peer": "...", "share": "short", "response": "alert",
//	 "alert": "illegal_parameter", "elapsed_ms": 3, "error": ""}
//
// response is one of:
//
//   - alert: the client sent an alert after the ServerHello;
//   - closed: the client closed the connection without an alert soon (within
//     closeQuickly) after the ServerHello;
//   - closed_late: the client closed it later, after waiting for the
//     server's next messages (its own timeout);
//   - waiting: the client was still waiting when the probe gave up;
//   - middlebox_reset, middlebox_closed: the middlebox modes reset or
//     closed the connection after a ClientHello with the hybrid share;
//   - no_hybrid_share: the ClientHello had no X25519MLKEM768 key share, so
//     no ServerHello was sent;
//   - no_client_hello: no ClientHello arrived.

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

type serverShareResult struct {
	Peer     string `json:"peer"`
	Share    string `json:"share"`
	Response string `json:"response"`
	Alert    string `json:"alert,omitempty"`
	// Fingerprints of the keys in the client's X25519MLKEM768 share, in
	// pqassay's format: "ML-KEM-768 <hex>", "X25519 <hex>", each the first
	// 16 hex digits of the key's SHA-256.
	KeyShares []string `json:"key_shares,omitempty"`
	ElapsedMS int64    `json:"elapsed_ms"`
	Error     string   `json:"error,omitempty"`
}

const (
	// How long the client gets to react to the ServerHello.
	serverShareWait = 4 * time.Second
	// A close without an alert this soon after the ServerHello counts as a
	// rejection; a later one is the client's own timeout.
	closeQuickly = 1500 * time.Millisecond
)

// clientHelloInfo is what the ServerHello needs from the ClientHello.
type clientHelloInfo struct {
	sessionID []byte
	suite     uint16
	share     []byte // the client's X25519MLKEM768 key share, if any
}

func readHandshakeMessage(conn net.Conn) ([]byte, error) {
	var msg []byte
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(conn, header); err != nil {
			return nil, err
		}
		payload := make([]byte, binary.BigEndian.Uint16(header[3:5]))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return nil, err
		}
		if header[0] != 0x16 {
			return nil, fmt.Errorf("unexpected record type %d before the ClientHello", header[0])
		}
		msg = append(msg, payload...)
		if len(msg) >= 4 {
			total := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
			if len(msg) >= total {
				return msg[:total], nil
			}
		}
	}
}

func parseClientHello(msg []byte) (clientHelloInfo, error) {
	var info clientHelloInfo
	errShort := errors.New("truncated ClientHello")
	if len(msg) < 4 || msg[0] != 1 {
		return info, errors.New("the first handshake message is not a ClientHello")
	}
	b := msg[4:]
	if len(b) < 2+32+1 {
		return info, errShort
	}
	b = b[34:]
	sid := int(b[0])
	if len(b) < 1+sid+2 {
		return info, errShort
	}
	info.sessionID = append([]byte(nil), b[1:1+sid]...)
	b = b[1+sid:]
	suitesLen := int(binary.BigEndian.Uint16(b))
	if len(b) < 2+suitesLen+1 {
		return info, errShort
	}
	for i := 0; i+1 < suitesLen; i += 2 {
		s := binary.BigEndian.Uint16(b[2+i:])
		if info.suite == 0 && s >= 0x1301 && s <= 0x1303 {
			info.suite = s
		}
	}
	b = b[2+suitesLen:]
	compLen := int(b[0])
	if len(b) < 1+compLen+2 {
		return info, errShort
	}
	b = b[1+compLen:]
	extLen := int(binary.BigEndian.Uint16(b))
	b = b[2:]
	if len(b) < extLen {
		return info, errShort
	}
	b = b[:extLen]
	for len(b) >= 4 {
		typ, l := int(binary.BigEndian.Uint16(b)), int(binary.BigEndian.Uint16(b[2:]))
		if len(b) < 4+l {
			return info, errShort
		}
		if typ == 51 && l >= 2 { // key_share
			shares := b[6 : 4+l]
			for len(shares) >= 4 {
				group, sl := binary.BigEndian.Uint16(shares), int(binary.BigEndian.Uint16(shares[2:]))
				if len(shares) < 4+sl {
					break
				}
				if group == groupX25519MLKEM768 {
					info.share = shares[4 : 4+sl]
				}
				shares = shares[4+sl:]
			}
		}
		b = b[4+l:]
	}
	if info.suite == 0 {
		return info, errors.New("the ClientHello offers no TLS 1.3 cipher suite")
	}
	return info, nil
}

// serverShare builds the server's X25519MLKEM768 share for MODE from the
// client's share (encapsulation key, then X25519 public key).
func serverShare(mode string, client []byte) ([]byte, error) {
	if len(client) != mlkem.EncapsulationKeySize768+32 {
		return nil, fmt.Errorf("the client's X25519MLKEM768 share has %d bytes, not %d",
			len(client), mlkem.EncapsulationKeySize768+32)
	}
	ek, err := mlkem.NewEncapsulationKey768(client[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, fmt.Errorf("the client's ML-KEM encapsulation key is invalid: %v", err)
	}
	_, ciphertext := ek.Encapsulate()
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	switch mode {
	case "valid":
		return append(ciphertext, x.PublicKey().Bytes()...), nil
	case "short":
		share := append(ciphertext, x.PublicKey().Bytes()...)
		return share[:len(share)-1], nil
	case "zero-x25519":
		return append(ciphertext, make([]byte, 32)...), nil
	}
	return nil, fmt.Errorf("unknown -hybrid-share mode %q for server mode", mode)
}

func serverHello(info clientHelloInfo, share []byte) []byte {
	var exts []byte
	exts = append(exts, ext(43, u16(0x0304))...) // supported_versions: TLS 1.3
	entry := append(append(u16(groupX25519MLKEM768), u16(len(share))...), share...)
	exts = append(exts, ext(51, entry)...) // key_share

	body := []byte{0x03, 0x03}
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	body = append(body, random...)
	body = append(body, byte(len(info.sessionID)))
	body = append(body, info.sessionID...)
	body = append(body, u16(int(info.suite))...)
	body = append(body, 0) // null compression
	body = append(body, append(u16(len(exts)), exts...)...)

	hs := append([]byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{0x16, 0x03, 0x03, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// readClientReaction classifies what the client does after the ServerHello.
// ChangeCipherSpec records (middlebox compatibility mode) are skipped.
func readClientReaction(conn net.Conn, sent time.Time, res *serverShareResult) {
	_ = conn.SetReadDeadline(sent.Add(serverShareWait))
	defer func() { res.ElapsedMS = time.Since(sent).Milliseconds() }()
	for {
		header := make([]byte, 5)
		_, err := io.ReadFull(conn, header)
		if err == nil {
			payload := make([]byte, binary.BigEndian.Uint16(header[3:5]))
			_, err = io.ReadFull(conn, payload)
			if err == nil {
				switch header[0] {
				case 0x14:
					continue
				case 0x15:
					res.Response = "alert"
					if len(payload) >= 2 {
						if name, ok := alertNames[payload[1]]; ok {
							res.Alert = name
						} else {
							res.Alert = fmt.Sprintf("alert %d", payload[1])
						}
					}
					return
				default:
					// An encrypted record: the client accepted the share
					// and went on (it would be its Finished).
					res.Response = "waiting"
					res.Error = fmt.Sprintf("the client sent a record of type %d", header[0])
					return
				}
			}
		}
		var ne net.Error
		switch {
		case errors.As(err, &ne) && ne.Timeout():
			res.Response = "waiting"
		case time.Since(sent) < closeQuickly:
			res.Response = "closed"
		default:
			res.Response = "closed_late"
		}
		return
	}
}

func handleServerShare(conn net.Conn, mode string, timeout time.Duration) serverShareResult {
	res := serverShareResult{Peer: runtime.Version() + " (hand-built ServerHello)", Share: mode}
	if strings.HasPrefix(mode, "middlebox-") {
		res.Peer = runtime.Version() + " (middlebox persona)"
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	msg, err := readHandshakeMessage(conn)
	if err != nil {
		res.Response, res.Error = "no_client_hello", err.Error()
		return res
	}
	info, err := parseClientHello(msg)
	if err != nil {
		res.Response, res.Error = "no_client_hello", err.Error()
		return res
	}
	if info.share == nil {
		res.Response = "no_hybrid_share"
		return res
	}
	res.KeyShares = shareFingerprints(info.share)
	switch mode {
	case "middlebox-reset":
		// SO_LINGER 0 makes Close send a RST instead of a FIN.
		if tcp, ok := conn.(*net.TCPConn); ok {
			if err := tcp.SetLinger(0); err != nil {
				res.Error = err.Error()
			}
		}
		res.Response = "middlebox_reset"
		return res
	case "middlebox-close":
		res.Response = "middlebox_closed"
		return res
	}
	share, err := serverShare(mode, info.share)
	if err != nil {
		res.Response, res.Error = "no_hybrid_share", err.Error()
		return res
	}
	_ = conn.SetDeadline(time.Time{})
	if _, err := conn.Write(serverHello(info, share)); err != nil {
		res.Response, res.Error = "closed", err.Error()
		return res
	}
	readClientReaction(conn, time.Now(), &res)
	return res
}

// serveServerShare accepts connections until the process is stopped and
// answers each with a ServerHello for MODE.
func serveServerShare(port int, mode string, timeout time.Duration) error {
	switch mode {
	case "valid", "short", "zero-x25519", "middlebox-reset", "middlebox-close":
	default:
		return fmt.Errorf("unknown -hybrid-share mode %q for server mode", mode)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, "ACCEPT")
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		res := handleServerShare(conn, mode, timeout)
		_ = conn.Close()
		out, _ := json.Marshal(res)
		fmt.Println(string(out))
	}
}

// shareFingerprints splits an X25519MLKEM768 key share into its ML-KEM-768
// encapsulation key and X25519 public key and fingerprints each, so that
// pqassay can see a client reuse either key between connections.
func shareFingerprints(share []byte) []string {
	fp := func(name string, b []byte) string {
		sum := sha256.Sum256(b)
		return name + " " + hex.EncodeToString(sum[:8])
	}
	if len(share) != mlkem.EncapsulationKeySize768+32 {
		return []string{fp("X25519MLKEM768", share)}
	}
	return []string{fp("ML-KEM-768", share[:mlkem.EncapsulationKeySize768]),
		fp("X25519", share[mlkem.EncapsulationKeySize768:])}
}
