# Notes on run-20261205 (T0–T2, JOSE)

Six implementations, three parameter sets. Machine: 2-vCPU cloud VM (see `env.json`).

## Outcome

- **T2 token verification:** 108/108 signer × verifier × parameter-set combinations verify,
  and every verifier returns the signed claims.
- **T1 public-key import and thumbprints:** 108/108 imports succeed; every implementation's
  RFC 7638 thumbprint equals an independent reference computation (members `alg`, `kty`, `pub`).
- **T1 private-key reuse:** 108/108. Every implementation can sign with a private AKP JWK
  (32-byte seed) exported by any other, and the key owner verifies the result.
- **T0 RFC 9964 Appendix A.1:** 15/18 rows pass every check. All six implementations import the
  RFC public keys, reproduce the RFC `kid` as the key thumbprint, and sign with the RFC
  all-zero seed keys in a way that all six verify. The three failures are Rust `jwt-simple`
  verifying the RFC example JWS.

## The jwt-simple T0 failure

`jwt-simple` only has a JWT API, so it parses every verified payload as JSON claims. The RFC
example payload is plain text, so verification ends with `expected value at line 1 column 1`.
A copy of the example JWS with one changed signature character fails earlier, with
`Signature tag didn't verify`. So `jwt-simple` accepts the RFC signature and only rejects the
non-JSON payload: an API-scope limitation, not a cryptographic or encoding incompatibility.

## Format differences (`formats.csv`)

- `jwt-simple` adds `"use": "sig"` to the JWKs it exports and adds `nbf` to the claims it signs;
  its tokens are therefore slightly longer (4,608 vs 4,586 characters for ML-DSA-65).
- Nimbus (Java) serialises the protected header as `{"typ":"JWT","alg":...}`; all others put
  `alg` first. Member order does not affect verification.
- All implementations export private keys as the 32-byte seed and public keys as the raw
  FIPS 204 encoding (1,312 / 1,952 / 2,592 bytes), as RFC 9964 requires.
- Nimbus `JWK.parse` rejects AKP keys (`Unsupported key type "kty" parameter: AKP`); the Java
  adapter parses them itself.
