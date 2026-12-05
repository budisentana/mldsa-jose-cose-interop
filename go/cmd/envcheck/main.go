// Command envcheck is a smoke check: ML-DSA JWS with lestrrat-go/jwx and go-jose,
// cross-verified, plus whether go-cose knows the ML-DSA COSE algorithms.
package main

import (
	"crypto/mldsa"
	"encoding/json"
	"fmt"

	gojose "github.com/go-jose/go-jose/v4"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/veraison/go-cose"
)

func main() {
	sets := []struct {
		name   string
		params mldsa.Parameters
		gj     gojose.SignatureAlgorithm
	}{
		{"ML-DSA-44", mldsa.MLDSA44(), gojose.MLDSA44},
		{"ML-DSA-65", mldsa.MLDSA65(), gojose.MLDSA65},
		{"ML-DSA-87", mldsa.MLDSA87(), gojose.MLDSA87},
	}
	payload := []byte(`{"sub":"env-check"}`)
	for _, s := range sets {
		sk, err := mldsa.GenerateKey(s.params)
		if err != nil {
			panic(err)
		}
		k, err := jwk.Import[jwk.Key](sk)
		if err != nil {
			panic(err)
		}
		b, _ := json.Marshal(k)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		alg, _ := jwa.LookupSignatureAlgorithm(s.name)
		tok, err := jws.Sign(payload, jws.WithKey(alg, sk))
		if err != nil {
			panic(err)
		}
		_, errJwx := jws.Verify(tok, jws.WithKey(alg, sk.PublicKey()))
		obj, err := gojose.ParseSigned(string(tok), []gojose.SignatureAlgorithm{s.gj})
		var errGj error = err
		if err == nil {
			_, errGj = obj.Verify(sk.PublicKey())
		}
		fmt.Printf("go jwx %s kty=%v token=%d verify=%v go-jose-verifies-jwx=%v\n",
			s.name, m["kty"], len(tok), errJwx == nil, errGj == nil)
	}
	_, err := cose.NewSigner(cose.Algorithm(-49), nil)
	fmt.Printf("go go-cose ML-DSA-65 (-49) native: %v (%v)\n", err == nil, err)
}
