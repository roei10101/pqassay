// kat-harness: the pqlitmus known-answer test contract, implemented with
// the Go standard library (crypto/mlkem and crypto/ecdh).
//
// pqlitmus writes one JSON request per line on stdin and expects one JSON
// response per line on stdout, in any order, matched by "id". Byte strings
// are lowercase hex. Requests:
//
//	{"id":"..","op":"mlkem768.keygen","seed":".."}         -> {"id":"..","ek":".."}
//	{"id":"..","op":"mlkem768.encaps","ek":"..","m":".."}  -> {"id":"..","c":"..","k":".."}
//	{"id":"..","op":"mlkem768.decaps","seed":"..","c":".."} -> {"id":"..","k":".."}
//	{"id":"..","op":"x25519","private":"..","public":".."} -> {"id":"..","shared":".."}
//
// and the same three ML-KEM operations for ML-KEM-1024 ("mlkem1024.*").
// The Go standard library has no ML-KEM-512, so "mlkem512.*" requests are
// answered as unsupported and pqlitmus leaves those checks out.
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
