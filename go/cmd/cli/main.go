// Command cli is the harness CLI for the Go JOSE libraries (see docs/cli-protocol.md).
//
//	cli -impl jwx|gojose JOBS.json RESULTS.jsonl
package main

import (
	"bufio"
	"crypto"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
)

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
	JWK     string `json:"jwk"`
	Warmup  int    `json:"warmup"`
	N       int    `json:"n"`
	RawKey  bool   `json:"raw_key"`
}

type result struct {
	ID    string  `json:"id"`
	OK    bool    `json:"ok"`
	Error *string `json:"error"`
	Value *string `json:"value"`
}

type impl interface {
	keygen(j job) error
	sign(j job) error
	verify(j job) (string, error)
	importPub(j job) error
	thumbprint(j job) (string, error)
	// prepare parses keys once and returns sign and verify closures for benchmarking.
	prepare(j job) (func() (string, error), func(string) error, error)
}

func params(alg string) (mldsa.Parameters, error) {
	switch alg {
	case "ML-DSA-44":
		return mldsa.MLDSA44(), nil
	case "ML-DSA-65":
		return mldsa.MLDSA65(), nil
	case "ML-DSA-87":
		return mldsa.MLDSA87(), nil
	}
	return mldsa.Parameters{}, fmt.Errorf("unsupported alg %q", alg)
}

func readToken(p string) (string, error) {
	b, err := os.ReadFile(p)
	return strings.TrimSpace(string(b)), err
}

// ---- lestrrat-go/jwx ----

type jwxImpl struct{}

func (jwxImpl) alg(name string) (jwa.SignatureAlgorithm, error) {
	a, ok := jwa.LookupSignatureAlgorithm(name)
	if !ok {
		return a, fmt.Errorf("jwx: unknown alg %q", name)
	}
	return a, nil
}

func (jwxImpl) parse(p string) (jwk.Key, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	return jwk.ParseKey(b)
}

func (x jwxImpl) keygen(j job) error {
	ps, err := params(j.Alg)
	if err != nil {
		return err
	}
	sk, err := mldsa.GenerateKey(ps)
	if err != nil {
		return err
	}
	k, err := jwk.Import[jwk.Key](sk)
	if err != nil {
		return err
	}
	pk, err := jwk.PublicKeyOf(k)
	if err != nil {
		return err
	}
	for path, key := range map[string]jwk.Key{j.OutPriv: k, j.OutPub: pk} {
		b, err := json.Marshal(key)
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (x jwxImpl) sign(j job) error {
	a, err := x.alg(j.Alg)
	if err != nil {
		return err
	}
	k, err := x.parse(j.Priv)
	if err != nil {
		return err
	}
	payload, err := os.ReadFile(j.Payload)
	if err != nil {
		return err
	}
	h := jws.NewHeaders()
	if err := h.Set("typ", "JWT"); err != nil {
		return err
	}
	tok, err := jws.Sign(payload, jws.WithKey(a, k, jws.WithProtectedHeaders(h)))
	if err != nil {
		return err
	}
	return os.WriteFile(j.Out, tok, 0o644)
}

func (x jwxImpl) verify(j job) (string, error) {
	a, err := x.alg(j.Alg)
	if err != nil {
		return "", err
	}
	k, err := x.parse(j.Pub)
	if err != nil {
		return "", err
	}
	tok, err := readToken(j.Token)
	if err != nil {
		return "", err
	}
	p, err := jws.Verify([]byte(tok), jws.WithKey(a, k))
	return string(p), err
}

func (x jwxImpl) importPub(j job) error {
	k, err := x.parse(j.JWK)
	if err != nil {
		return err
	}
	if _, isPriv := k.(jwk.AKPPrivateKey); isPriv {
		return errors.New("public JWK parsed as private key")
	}
	return nil
}

func (x jwxImpl) thumbprint(j job) (string, error) {
	k, err := x.parse(j.JWK)
	if err != nil {
		return "", err
	}
	t, err := k.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(t), err
}

func (x jwxImpl) prepare(j job) (func() (string, error), func(string) error, error) {
	a, err := x.alg(j.Alg)
	if err != nil {
		return nil, nil, err
	}
	sk, err := x.parse(j.Priv)
	if err != nil {
		return nil, nil, err
	}
	pk, err := x.parse(j.Pub)
	if err != nil {
		return nil, nil, err
	}
	payload, err := os.ReadFile(j.Payload)
	if err != nil {
		return nil, nil, err
	}
	h := jws.NewHeaders()
	if err := h.Set("typ", "JWT"); err != nil {
		return nil, nil, err
	}
	// With raw_key, sign with a *mldsa.PrivateKey exported once from the JWK. Signing with a
	// jwk.Key makes jwx rebuild the key from the seed (and re-check pub) on every call.
	var signKey any = sk
	if j.RawKey {
		raw, err := jwk.Export[*mldsa.PrivateKey](sk)
		if err != nil {
			return nil, nil, err
		}
		signKey = raw
	}
	sign := func() (string, error) {
		t, err := jws.Sign(payload, jws.WithKey(a, signKey, jws.WithProtectedHeaders(h)))
		return string(t), err
	}
	verify := func(tok string) error {
		_, err := jws.Verify([]byte(tok), jws.WithKey(a, pk))
		return err
	}
	return sign, verify, nil
}

// ---- go-jose/go-jose ----

type goJoseImpl struct{}

func (goJoseImpl) parse(p string) (*gojose.JSONWebKey, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var k gojose.JSONWebKey
	if err := k.UnmarshalJSON(b); err != nil {
		return nil, err
	}
	return &k, nil
}

func (g goJoseImpl) keygen(j job) error {
	ps, err := params(j.Alg)
	if err != nil {
		return err
	}
	sk, err := mldsa.GenerateKey(ps)
	if err != nil {
		return err
	}
	priv := gojose.JSONWebKey{Key: sk, Algorithm: j.Alg}
	pub := priv.Public()
	for path, key := range map[string]*gojose.JSONWebKey{j.OutPriv: &priv, j.OutPub: &pub} {
		b, err := key.MarshalJSON()
		if err != nil {
			return err
		}
		if err := os.WriteFile(path, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func (g goJoseImpl) sign(j job) error {
	k, err := g.parse(j.Priv)
	if err != nil {
		return err
	}
	payload, err := os.ReadFile(j.Payload)
	if err != nil {
		return err
	}
	s, err := gojose.NewSigner(gojose.SigningKey{Algorithm: gojose.SignatureAlgorithm(j.Alg), Key: k.Key},
		(&gojose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return err
	}
	obj, err := s.Sign(payload)
	if err != nil {
		return err
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		return err
	}
	return os.WriteFile(j.Out, []byte(tok), 0o644)
}

func (g goJoseImpl) verify(j job) (string, error) {
	k, err := g.parse(j.Pub)
	if err != nil {
		return "", err
	}
	tok, err := readToken(j.Token)
	if err != nil {
		return "", err
	}
	obj, err := gojose.ParseSigned(tok, []gojose.SignatureAlgorithm{gojose.SignatureAlgorithm(j.Alg)})
	if err != nil {
		return "", err
	}
	p, err := obj.Verify(k.Key)
	return string(p), err
}

func (g goJoseImpl) importPub(j job) error {
	k, err := g.parse(j.JWK)
	if err != nil {
		return err
	}
	if !k.IsPublic() {
		return errors.New("public JWK parsed as private key")
	}
	return nil
}

func (g goJoseImpl) thumbprint(j job) (string, error) {
	k, err := g.parse(j.JWK)
	if err != nil {
		return "", err
	}
	t, err := k.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(t), err
}

func (g goJoseImpl) prepare(j job) (func() (string, error), func(string) error, error) {
	sk, err := g.parse(j.Priv)
	if err != nil {
		return nil, nil, err
	}
	pk, err := g.parse(j.Pub)
	if err != nil {
		return nil, nil, err
	}
	payload, err := os.ReadFile(j.Payload)
	if err != nil {
		return nil, nil, err
	}
	alg := gojose.SignatureAlgorithm(j.Alg)
	signer, err := gojose.NewSigner(gojose.SigningKey{Algorithm: alg, Key: sk.Key}, (&gojose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return nil, nil, err
	}
	sign := func() (string, error) {
		obj, err := signer.Sign(payload)
		if err != nil {
			return "", err
		}
		return obj.CompactSerialize()
	}
	verify := func(tok string) error {
		obj, err := gojose.ParseSigned(tok, []gojose.SignatureAlgorithm{alg})
		if err != nil {
			return err
		}
		_, err = obj.Verify(pk.Key)
		return err
	}
	return sign, verify, nil
}

// bench times sign and verify in-process; keys are parsed once, outside the timed loop.
func bench(im impl, j job) (string, error) {
	sign, verify, err := im.prepare(j)
	if err != nil {
		return "", err
	}
	tok, err := sign()
	if err != nil {
		return "", err
	}
	for i := 0; i < j.Warmup; i++ {
		if _, err := sign(); err != nil {
			return "", err
		}
		if err := verify(tok); err != nil {
			return "", err
		}
	}
	out := map[string][]int64{"sign": make([]int64, 0, j.N), "verify": make([]int64, 0, j.N)}
	for i := 0; i < j.N; i++ {
		t := time.Now()
		if _, err := sign(); err != nil {
			return "", err
		}
		out["sign"] = append(out["sign"], time.Since(t).Nanoseconds())
	}
	for i := 0; i < j.N; i++ {
		t := time.Now()
		if err := verify(tok); err != nil {
			return "", err
		}
		out["verify"] = append(out["verify"], time.Since(t).Nanoseconds())
	}
	b, err := json.Marshal(out)
	return string(b), err
}

// ---- runner ----

func run(im impl, j job) (string, error) {
	switch j.Op {
	case "keygen":
		return "", im.keygen(j)
	case "sign":
		return "", im.sign(j)
	case "verify":
		return im.verify(j)
	case "import_pub":
		return "", im.importPub(j)
	case "thumbprint":
		return im.thumbprint(j)
	case "bench":
		return bench(im, j)
	}
	return "", fmt.Errorf("unknown op %q", j.Op)
}

func main() {
	which := flag.String("impl", "jwx", "jwx or gojose")
	flag.Parse()
	var im impl
	switch *which {
	case "jwx":
		im = jwxImpl{}
	case "gojose":
		im = goJoseImpl{}
	default:
		fmt.Fprintln(os.Stderr, "unknown -impl")
		os.Exit(2)
	}
	b, err := os.ReadFile(flag.Arg(0))
	if err != nil {
		panic(err)
	}
	var jobs struct {
		Jobs []job `json:"jobs"`
	}
	if err := json.Unmarshal(b, &jobs); err != nil {
		panic(err)
	}
	f, err := os.Create(flag.Arg(1))
	if err != nil {
		panic(err)
	}
	defer f.Close()
	w := bufio.NewWriter(f)
	defer w.Flush()
	enc := json.NewEncoder(w)
	for _, j := range jobs.Jobs {
		res := result{ID: j.ID, OK: true}
		v, err := func() (v string, err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("panic: %v", r)
				}
			}()
			return run(im, j)
		}()
		if err != nil {
			msg := fmt.Sprintf("%T: %v", err, err)
			res.OK, res.Error = false, &msg
		} else if v != "" {
			res.Value = &v
		}
		_ = enc.Encode(res)
	}
}
