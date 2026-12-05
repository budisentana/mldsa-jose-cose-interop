// Command cosecli is the COSE harness CLI for veraison/go-cose (see docs/cli-protocol.md).
//
// go-cose v1.3.0 has no ML-DSA algorithm and its Key type rejects kty 7 (AKP), so this is
// an adapter: go-cose encodes and checks COSE_Sign1 messages through custom Signer and
// Verifier implementations backed by Go's crypto/mldsa, and AKP COSE_Keys are decoded
// here with fxamacker/cbor.
//
//	cosecli JOBS.json RESULTS.jsonl
package main

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/fxamacker/cbor/v2"
	"github.com/veraison/go-cose"
)

const (
	labelKty  = 1
	labelAlg  = 3
	labelPub  = -1
	labelPriv = -2
	ktyAKP    = 7
)

var algs = map[string]cose.Algorithm{"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50}

func params(a cose.Algorithm) (mldsa.Parameters, error) {
	switch a {
	case -48:
		return mldsa.MLDSA44(), nil
	case -49:
		return mldsa.MLDSA65(), nil
	case -50:
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("unsupported COSE alg %d", a)
}

type job struct {
	ID      string `json:"id"`
	Op      string `json:"op"`
	Alg     string `json:"alg"`
	OutPriv string `json:"out_priv"`
	OutPub  string `json:"out_pub"`
	Priv    string `json:"priv"`
	Pub     string `json:"pub"`
	Payload string `json:"payload"`
	Out     string `json:"out"`
	Token   string `json:"token"`
	Key     string `json:"key"`
}

// ---- go-cose Signer / Verifier adapters ----

type signer struct {
	alg cose.Algorithm
	sk  *mldsa.PrivateKey
}

func (s signer) Algorithm() cose.Algorithm { return s.alg }
func (s signer) Sign(r io.Reader, content []byte) ([]byte, error) {
	return s.sk.Sign(r, content, nil) // empty context, as RFC 9964 requires
}

type verifier struct {
	alg cose.Algorithm
	pk  *mldsa.PublicKey
}

func (v verifier) Algorithm() cose.Algorithm { return v.alg }
func (v verifier) Verify(content, sig []byte) error {
	if err := mldsa.Verify(v.pk, content, sig, nil); err != nil {
		return cose.ErrVerification
	}
	return nil
}

// ---- AKP COSE_Key ----

type akp struct {
	alg  cose.Algorithm
	pub  []byte
	priv []byte
	has  map[int64]bool
}

func readKey(path string) (*akp, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m map[int64]cbor.RawMessage
	if err := cbor.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("COSE_Key: %w", err)
	}
	k := &akp{has: map[int64]bool{}}
	for l := range m {
		k.has[l] = true
	}
	var kty int64
	if raw, ok := m[labelKty]; !ok || cbor.Unmarshal(raw, &kty) != nil || kty != ktyAKP {
		return nil, fmt.Errorf("not an AKP COSE_Key (kty=%d)", kty)
	}
	var alg int64
	if raw, ok := m[labelAlg]; !ok || cbor.Unmarshal(raw, &alg) != nil {
		return nil, errors.New("AKP COSE_Key without alg")
	}
	k.alg = cose.Algorithm(alg)
	if raw, ok := m[labelPub]; !ok || cbor.Unmarshal(raw, &k.pub) != nil {
		return nil, errors.New("AKP COSE_Key without pub")
	}
	if raw, ok := m[labelPriv]; ok {
		if err := cbor.Unmarshal(raw, &k.priv); err != nil {
			return nil, errors.New("AKP priv is not a byte string")
		}
	}
	return k, nil
}

func (k *akp) public(want cose.Algorithm) (*mldsa.PublicKey, error) {
	if k.alg != want {
		return nil, fmt.Errorf("key alg %d != %d", k.alg, want)
	}
	ps, err := params(k.alg)
	if err != nil {
		return nil, err
	}
	return mldsa.NewPublicKey(ps, k.pub)
}

func (k *akp) private(want cose.Algorithm) (*mldsa.PrivateKey, error) {
	if k.alg != want {
		return nil, fmt.Errorf("key alg %d != %d", k.alg, want)
	}
	ps, err := params(k.alg)
	if err != nil {
		return nil, err
	}
	if k.priv == nil {
		return nil, errors.New("AKP COSE_Key without priv")
	}
	sk, err := mldsa.NewPrivateKey(ps, k.priv) // requires a 32-byte seed
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(sk.PublicKey().Bytes(), k.pub) {
		return nil, errors.New("pub does not match the key derived from priv")
	}
	return sk, nil
}

func encKey(alg cose.Algorithm, pub, priv []byte) ([]byte, error) {
	m := map[int64]any{labelKty: ktyAKP, labelAlg: int64(alg), labelPub: pub}
	if priv != nil {
		m[labelPriv] = priv
	}
	em, err := cbor.CoreDetEncOptions().EncMode()
	if err != nil {
		return nil, err
	}
	return em.Marshal(m)
}

// ---- ops ----

func run(j job) (string, error) {
	want, ok := algs[j.Alg]
	if !ok {
		return "", fmt.Errorf("unsupported alg %q", j.Alg)
	}
	switch j.Op {
	case "keygen":
		ps, _ := params(want)
		sk, err := mldsa.GenerateKey(ps)
		if err != nil {
			return "", err
		}
		seed := sk.Bytes()
		pub := sk.PublicKey().Bytes()
		for path, priv := range map[string][]byte{j.OutPriv: seed, j.OutPub: nil} {
			b, err := encKey(want, pub, priv)
			if err != nil {
				return "", err
			}
			if err := os.WriteFile(path, b, 0o644); err != nil {
				return "", err
			}
		}
		return "", nil
	case "sign":
		k, err := readKey(j.Priv)
		if err != nil {
			return "", err
		}
		sk, err := k.private(want)
		if err != nil {
			return "", err
		}
		payload, err := os.ReadFile(j.Payload)
		if err != nil {
			return "", err
		}
		msg := cose.NewSign1Message()
		msg.Payload = payload
		msg.Headers.Protected.SetAlgorithm(want)
		if err := msg.Sign(rand.Reader, nil, signer{want, sk}); err != nil {
			return "", err
		}
		b, err := msg.MarshalCBOR() // tagged COSE_Sign1
		if err != nil {
			return "", err
		}
		return "", os.WriteFile(j.Out, b, 0o644)
	case "verify":
		k, err := readKey(j.Pub)
		if err != nil {
			return "", err
		}
		pk, err := k.public(want)
		if err != nil {
			return "", err
		}
		b, err := os.ReadFile(j.Token)
		if err != nil {
			return "", err
		}
		var msg cose.Sign1Message
		if err := msg.UnmarshalCBOR(b); err != nil {
			var um cose.UntaggedSign1Message
			if err2 := um.UnmarshalCBOR(b); err2 != nil {
				return "", err
			}
			msg = cose.Sign1Message(um)
		}
		if err := msg.Verify(nil, verifier{want, pk}); err != nil {
			return "", err
		}
		return hex.EncodeToString(msg.Payload), nil
	case "import_pub":
		k, err := readKey(j.Key)
		if err != nil {
			return "", err
		}
		if k.has[labelPriv] {
			return "", errors.New("public COSE_Key contains priv")
		}
		_, err = k.public(want)
		return "", err
	}
	return "", fmt.Errorf("unknown op %q", j.Op)
}

func main() {
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var jobs struct {
		Jobs []job `json:"jobs"`
	}
	if err := json.Unmarshal(b, &jobs); err != nil {
		panic(err)
	}
	f, err := os.Create(os.Args[2])
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	enc := json.NewEncoder(w)
	for _, j := range jobs.Jobs {
		res := map[string]any{"id": j.ID, "ok": true, "error": nil, "value": nil}
		v, err := func() (v string, err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panic: %v", r)
				}
			}()
			return run(j)
		}()
		if err != nil {
			res["ok"], res["error"] = false, fmt.Sprintf("%T: %v", err, err)
		} else if v != "" {
			res["value"] = v
		}
		_ = enc.Encode(res)
	}
}
