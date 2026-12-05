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
