// kat-harness: the pqassay known-answer test contract, implemented with
// the Go standard library (crypto/mlkem and crypto/ecdh).
//
// pqassay writes one JSON request per line on stdin and expects one JSON
// response per line on stdout, in any order, matched by "id". Byte strings
// are lowercase hex. Requests:
//
//	{"id":"..","op":"mlkem768.keygen","seed":".."}         -> {"id":"..","ek":".."}
//	{"id":"..","op":"mlkem768.encaps","ek":"..","m":".."}  -> {"id":"..","c":"..","k":".."}
//	{"id":"..","op":"mlkem768.decaps","seed":"..","c":".."} -> {"id":"..","k":".."}
//	{"id":"..","op":"x25519","private":"..","public":".."} -> {"id":"..","shared":".."}
//
// and the same three ML-KEM operations for ML-KEM-1024 ("mlkem1024.*").
//
// The hybrid combiners, as a TLS X25519MLKEM768 or SSH
// mlkem768x25519-sha256 client (decaps) and server (encaps):
//
//	{"id":"..","op":"x25519mlkem768.decaps","seed":"..","x25519_private":"..","share":".."} -> {"id":"..","k":".."}
//	{"id":"..","op":"x25519mlkem768.encaps","client_share":"..","m":"..","x25519_private":".."}
//	    -> {"id":"..","server_share":"..","k":".."}
//
// and the same two for "mlkem768x25519-sha256.*". Shares are the ML-KEM part
// followed by the X25519 public key; the secret is the ML-KEM secret
// followed by the X25519 secret (TLS) or SHA-256 of that (SSH).
// The Go standard library has no ML-KEM-512, so "mlkem512.*" requests are
// answered as unsupported and pqassay leaves those checks out.
//
// A rejected input answers {"id":"..","error":"reason"}; an operation the
// code under test does not implement answers {"id":"..","unsupported":true}.
//
// This is the reference that every check must pass; in a real repository
// the harness calls the code under test instead of the standard library.
package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
)

type request struct {
	ID      string `json:"id"`
	Op      string `json:"op"`
	Seed    string `json:"seed"`
	EK      string `json:"ek"`
	M       string `json:"m"`
	C       string `json:"c"`
	Private string `json:"private"`
	Public  string `json:"public"`

	// Hybrid combiner requests.
	XPrivate    string `json:"x25519_private"`
	Share       string `json:"share"`
	ClientShare string `json:"client_share"`
}

type response map[string]any

func unhex(fields ...string) ([][]byte, error) {
	out := make([][]byte, len(fields))
	for i, f := range fields {
		b, err := hex.DecodeString(f)
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

// kem wraps one ML-KEM parameter set of crypto/mlkem.
type kem struct {
	newDK  func(seed []byte) (decapsulator, error)
	newEK  func(ek []byte) (any, error)
	encaps func(ek any, m []byte) (k, c []byte, err error)
}

type decapsulator interface {
	Decapsulate(c []byte) ([]byte, error)
	EncapsulationKeyBytes() []byte
}

type dk768 struct{ *mlkem.DecapsulationKey768 }

func (d dk768) EncapsulationKeyBytes() []byte { return d.EncapsulationKey().Bytes() }

type dk1024 struct{ *mlkem.DecapsulationKey1024 }

func (d dk1024) EncapsulationKeyBytes() []byte { return d.EncapsulationKey().Bytes() }

var mlkem768 = kem{
	newDK: func(seed []byte) (decapsulator, error) {
		dk, err := mlkem.NewDecapsulationKey768(seed)
		return dk768{dk}, err
	},
	newEK: func(ek []byte) (any, error) { return mlkem.NewEncapsulationKey768(ek) },
	encaps: func(ek any, m []byte) ([]byte, []byte, error) {
		return mlkemtest.Encapsulate768(ek.(*mlkem.EncapsulationKey768), m)
	},
}

var mlkem1024 = kem{
	newDK: func(seed []byte) (decapsulator, error) {
		dk, err := mlkem.NewDecapsulationKey1024(seed)
		return dk1024{dk}, err
	},
	newEK: func(ek []byte) (any, error) { return mlkem.NewEncapsulationKey1024(ek) },
	encaps: func(ek any, m []byte) ([]byte, []byte, error) {
		return mlkemtest.Encapsulate1024(ek.(*mlkem.EncapsulationKey1024), m)
	},
}

func keygen(req request, p kem) response {
	b, err := unhex(req.Seed)
	if err != nil {
		return response{"error": err.Error()}
	}
	dk, err := p.newDK(b[0])
	if err != nil {
		return response{"error": err.Error()}
	}
	return response{"ek": hex.EncodeToString(dk.EncapsulationKeyBytes())}
}

func encaps(req request, p kem) response {
	b, err := unhex(req.EK, req.M)
	if err != nil {
		return response{"error": err.Error()}
	}
	ek, err := p.newEK(b[0])
	if err != nil {
		return response{"error": err.Error()}
	}
	k, c, err := p.encaps(ek, b[1])
	if err != nil {
		return response{"error": err.Error()}
	}
	return response{"c": hex.EncodeToString(c), "k": hex.EncodeToString(k)}
}

func decaps(req request, p kem) response {
	b, err := unhex(req.Seed, req.C)
	if err != nil {
		return response{"error": err.Error()}
	}
	dk, err := p.newDK(b[0])
	if err != nil {
		return response{"error": err.Error()}
	}
	k, err := dk.Decapsulate(b[1])
	if err != nil {
		return response{"error": err.Error()}
	}
	return response{"k": hex.EncodeToString(k)}
}

// combine joins the ML-KEM-768 and X25519 secrets of a hybrid: TLS
// X25519MLKEM768 concatenates them, SSH mlkem768x25519-sha256 hashes the
// concatenation with SHA-256 (RFC 10042).
type combine func(kMLKEM, kX25519 []byte) []byte

// BROKEN on purpose: the TLS secret puts the X25519 secret first, the
// order of the older X25519Kyber768Draft00 and of the NIST-curve hybrids
// (SecP256r1MLKEM768). X25519MLKEM768 puts ML-KEM first. The SSH combiner
// is right, so only the X25519MLKEM768 checks fail.
func tlsCombine(kMLKEM, kX25519 []byte) []byte {
	return append(append([]byte{}, kX25519...), kMLKEM...)
}

func sshCombine(kMLKEM, kX25519 []byte) []byte {
	sum := sha256.Sum256(append(append([]byte{}, kMLKEM...), kX25519...))
	return sum[:]
}

// x25519 is the X25519 half; crypto/ecdh refuses an all-zero result
// (low-order public keys), as RFC 8446 and RFC 8731 require.
func x25519(private, public []byte) ([]byte, *ecdh.PrivateKey, error) {
	priv, err := ecdh.X25519().NewPrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	pub, err := ecdh.X25519().NewPublicKey(public)
	if err != nil {
		return nil, nil, err
	}
	shared, err := priv.ECDH(pub)
	return shared, priv, err
}

func hybridDecaps(req request, join combine) response {
	b, err := unhex(req.Seed, req.XPrivate, req.Share)
	if err != nil {
		return response{"error": err.Error()}
	}
	share := b[2]
	if len(share) != mlkem.CiphertextSize768+32 {
		return response{"error": fmt.Sprintf("share is %d bytes", len(share))}
	}
	dk, err := mlkem.NewDecapsulationKey768(b[0])
	if err != nil {
		return response{"error": err.Error()}
	}
	kMLKEM, err := dk.Decapsulate(share[:mlkem.CiphertextSize768])
	if err != nil {
		return response{"error": err.Error()}
	}
	kX25519, _, err := x25519(b[1], share[mlkem.CiphertextSize768:])
	if err != nil {
		return response{"error": err.Error()}
	}
	return response{"k": hex.EncodeToString(join(kMLKEM, kX25519))}
}

func hybridEncaps(req request, join combine) response {
	b, err := unhex(req.ClientShare, req.M, req.XPrivate)
	if err != nil {
		return response{"error": err.Error()}
	}
	share := b[0]
	if len(share) != mlkem.EncapsulationKeySize768+32 {
		return response{"error": fmt.Sprintf("client share is %d bytes", len(share))}
	}
	ek, err := mlkem.NewEncapsulationKey768(share[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return response{"error": err.Error()}
	}
	kMLKEM, c, err := mlkemtest.Encapsulate768(ek, b[1])
	if err != nil {
		return response{"error": err.Error()}
	}
	kX25519, priv, err := x25519(b[2], share[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return response{"error": err.Error()}
	}
	serverShare := append(c, priv.PublicKey().Bytes()...)
	return response{"server_share": hex.EncodeToString(serverShare),
		"k": hex.EncodeToString(join(kMLKEM, kX25519))}
}

func handle(req request) response {
	switch req.Op {
	case "mlkem768.keygen":
		return keygen(req, mlkem768)
	case "mlkem768.encaps":
		return encaps(req, mlkem768)
	case "mlkem768.decaps":
		return decaps(req, mlkem768)
	case "mlkem1024.keygen":
		return keygen(req, mlkem1024)
	case "mlkem1024.encaps":
		return encaps(req, mlkem1024)
	case "mlkem1024.decaps":
		return decaps(req, mlkem1024)
	case "x25519mlkem768.decaps":
		return hybridDecaps(req, tlsCombine)
	case "x25519mlkem768.encaps":
		return hybridEncaps(req, tlsCombine)
	case "mlkem768x25519-sha256.decaps":
		return hybridDecaps(req, sshCombine)
	case "mlkem768x25519-sha256.encaps":
		return hybridEncaps(req, sshCombine)
	case "x25519":
		b, err := unhex(req.Private, req.Public)
		if err != nil {
			return response{"error": err.Error()}
		}
		priv, err := ecdh.X25519().NewPrivateKey(b[0])
		if err != nil {
			return response{"error": err.Error()}
		}
		pub, err := ecdh.X25519().NewPublicKey(b[1])
		if err != nil {
			return response{"error": err.Error()}
		}
		shared, err := priv.ECDH(pub)
		if err != nil {
			return response{"error": err.Error()}
		}
		return response{"shared": hex.EncodeToString(shared)}
	}
	return response{"unsupported": true}
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)
	for in.Scan() {
		var req request
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			fmt.Fprintln(os.Stderr, "bad request:", err)
			os.Exit(1)
		}
		resp := handle(req)
		resp["id"] = req.ID
		if err := enc.Encode(resp); err != nil {
			os.Exit(1)
		}
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
