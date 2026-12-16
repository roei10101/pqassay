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
// A rejected input answers {"id":"..","error":"reason"}; an operation the
// code under test does not implement answers {"id":"..","unsupported":true}.
//
// BROKEN on purpose: encapsulation keys are "normalized" by reducing every
// coefficient modulo q before use, so keys that fail the FIPS 203 modulus
// check (section 7.2) are accepted instead of rejected.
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

// reduce re-encodes the 12-bit coefficients of an ML-KEM-768 encapsulation
// key (3 x 256 coefficients, then 32 bytes of rho) modulo q = 3329.
func reduce(ek []byte) []byte {
	const q, polyBytes = 3329, 3 * 384
	if len(ek) != polyBytes+32 {
		return ek
	}
	out := append([]byte{}, ek...)
	for i := 0; i < polyBytes; i += 3 {
		a := (uint16(out[i]) | uint16(out[i+1]&0x0f)<<8) % q
		b := (uint16(out[i+1])>>4 | uint16(out[i+2])<<4) % q
		out[i] = byte(a)
		out[i+1] = byte(a>>8) | byte(b<<4)
		out[i+2] = byte(b >> 4)
	}
	return out
}

func handle(req request) response {
	switch req.Op {
	case "mlkem768.keygen":
		b, err := unhex(req.Seed)
		if err != nil {
			return response{"error": err.Error()}
		}
		dk, err := mlkem.NewDecapsulationKey768(b[0])
		if err != nil {
			return response{"error": err.Error()}
		}
		return response{"ek": hex.EncodeToString(dk.EncapsulationKey().Bytes())}
	case "mlkem768.encaps":
		b, err := unhex(req.EK, req.M)
		if err != nil {
			return response{"error": err.Error()}
		}
		ek, err := mlkem.NewEncapsulationKey768(reduce(b[0]))
		if err != nil {
			return response{"error": err.Error()}
		}
		k, c, err := mlkemtest.Encapsulate768(ek, b[1])
		if err != nil {
			return response{"error": err.Error()}
		}
		return response{"c": hex.EncodeToString(c), "k": hex.EncodeToString(k)}
	case "mlkem768.decaps":
		b, err := unhex(req.Seed, req.C)
		if err != nil {
			return response{"error": err.Error()}
		}
		dk, err := mlkem.NewDecapsulationKey768(b[0])
		if err != nil {
			return response{"error": err.Error()}
		}
		k, err := dk.Decapsulate(b[1])
		if err != nil {
			return response{"error": err.Error()}
		}
		return response{"k": hex.EncodeToString(k)}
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
