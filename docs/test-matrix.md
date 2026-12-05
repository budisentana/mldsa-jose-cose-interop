# Research questions and test matrix

## Research questions

- **RQ1 – Readiness.** Six months after RFC 9964, which mainstream JOSE/COSE libraries in
  Go, Java, Python, Rust and Node support ML-DSA natively, and which key representations
  (JWK/COSE_Key AKP, PEM/SPKI, raw, seed vs. expanded private key) do they expose?
- **RQ2 – Cross-language interoperability.** For every signer → verifier pair and every
  parameter set, does a token issued by one implementation verify in another? When it
  does not, which layer fails: `alg` identifier, `kty`, private-key form, public-key
  encoding, signing context, `kid`/thumbprint, or base64url/CBOR handling?
- **RQ3 – Error handling and robustness.** Do implementations reject the same malformed or
  adversarial tokens, and do they report comparable error categories? Does any
  implementation accept a token it should reject?
- **RQ4 – Secondary.** How much do sign/verify latencies differ between implementations for
  the same token? Measured on a 2-vCPU cloud VM; reported as relative, not absolute, cost.

## Implementations under test

JOSE: Go jwx, Go go-jose, Python jwcrypto, Rust jwt-simple, Node jose (all native);
Java Nimbus + Bouncy Castle (adapter).

COSE: Node cose-ts (native), Rust coset + ml-dsa (structural), Go go-cose + crypto/mldsa
(adapter), Python reference implementation (cbor2 + cryptography; pycose cannot hold AKP keys).
Java is not covered for COSE.

Parameter sets: ML-DSA-44, ML-DSA-65, ML-DSA-87. ES256 and EdDSA run as harness controls.

Every implementation is wrapped by a CLI with the same commands (`keygen`, `sign`,
`verify`, `import`, `thumbprint`) and JSON output; a driver runs the matrices and writes CSV.

## Test blocks

| Block | What | Output |
|---|---|---|
| T0 Known answers | RFC 9964 Appendix A JWK/COSE_Key examples imported and checked by every implementation | conformance yes/no |
| T1 Key import | each implementation imports the others' public JWK, private JWK (seed) and PEM; RFC 7638 / RFC 9679 thumbprints compared | N×N import matrix |
| T2 Token interop | each signer writes tokens to a shared vector directory; each verifier checks all of them | N×N×3 verify matrix with failure layer |
| T3 Negative cases | 31 cases: wrong parameter set, `alg` confusion (ML-DSA ↔ ES256), `alg: none`, tampered / truncated / extended signature, changed payload, non-empty context, duplicate `alg`, unknown `crit`, non-base64url encoding, embedded attacker `jwk`, empty and 1 MiB payloads; pre-RFC and OKP-style keys, AKP key without `alg`, wrong-length keys (at import and at use), expanded and short private keys, mismatched `pub`/`priv`, draft-06 `seed` member (full list in `driver/run_t3.py`) | accept/reject + error taxonomy |
| T4 COSE | RFC 9964 Appendix A.2 examples; COSE_Key import, private-key reuse and COSE_Sign1 verification across the COSE implementations; 20 COSE negative cases (crit, AAD, tags, duplicate labels, unprotected alg, key encodings) | 4×4×3 matrices + accept/reject table |
| T5 Speed (secondary) | in-process sign/verify per implementation on identical keys and payload; 1,000 warm-up + 1,000 timed ops, 5 repetitions in fresh processes, rotated order; jwx also timed with a pre-exported raw key | median, p95, p99, run-to-run spread; limitation stated |

## Scope boundaries

- No transport, header-size or gRPC metadata measurements.
- No re-characterisation of ML-DSA computational cost; T5 compares libraries only.
- COSE is checked as a format and interoperability question only; no CoAP or constrained-device settings.
