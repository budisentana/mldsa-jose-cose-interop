# Results run-20261205

Cells count passing parameter sets (ML-DSA-44/65/87).

## T0 – RFC 9964 Appendix A.1: 15/18 implementation×alg rows pass every check

See `t0_rfc9964.csv`.

## T1 – public JWK import + RFC 7638 thumbprint (importer rows, key owner columns)

| importer \ key_owner | go-jwx | go-gojose | java-nimbus | py-jwcrypto | rs-jwtsimple | node-jose |
|---|---|---|---|---|---|---|
| go-jwx | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| go-gojose | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| java-nimbus | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| py-jwcrypto | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| rs-jwtsimple | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| node-jose | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |

## T1 – private JWK reuse (key owner rows, signer columns; owner verifies the result)

| key_owner \ signer_using_owner_priv | go-jwx | go-gojose | java-nimbus | py-jwcrypto | rs-jwtsimple | node-jose |
|---|---|---|---|---|---|---|
| go-jwx | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| go-gojose | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| java-nimbus | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| py-jwcrypto | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| rs-jwtsimple | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| node-jose | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |

## T2 – token verification (signer rows, verifier columns)

| signer \ verifier | go-jwx | go-gojose | java-nimbus | py-jwcrypto | rs-jwtsimple | node-jose |
|---|---|---|---|---|---|---|
| go-jwx | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| go-gojose | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| java-nimbus | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| py-jwcrypto | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| rs-jwtsimple | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |
| node-jose | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 | 3/3 |

## Failures

- **rs-jwtsimple**: t0-verify: expected value at line 1 column 1
