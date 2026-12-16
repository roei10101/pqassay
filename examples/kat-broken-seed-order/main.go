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
// BROKEN on purpose: the 64-byte seed is taken as z || d instead of
// d || z (FIPS 203), a seed-format mix-up between libraries. Key generation
// and decapsulation give the wrong results; encapsulation is unaffected.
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

// swapSeed returns z || d for a seed d || z of 64 bytes.
func swapSeed(seed []byte) []byte {
	if len(seed) != 64 {
		return seed
	}
	return append(append([]byte{}, seed[32:]...), seed[:32]...)
}

func handle(req request) response {
	switch req.Op {
	case "mlkem768.keygen":
		b, err := unhex(req.Seed)
		if err != nil {
			return response{"error": err.Error()}
		}
		dk, err := mlkem.NewDecapsulationKey768(swapSeed(b[0]))
		if err != nil {
			return response{"error": err.Error()}
		}
		return response{"ek": hex.EncodeToString(dk.EncapsulationKey().Bytes())}
	case "mlkem768.encaps":
		b, err := unhex(req.EK, req.M)
		if err != nil {
			return response{"error": err.Error()}
		}
		ek, err := mlkem.NewEncapsulationKey768(b[0])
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
		dk, err := mlkem.NewDecapsulationKey768(swapSeed(b[0]))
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
