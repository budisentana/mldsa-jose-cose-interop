# T3 negative cases, run-20261205

Parameter set ML-DSA-65. A = accepted, R = rejected, **!** = differs from the expected outcome.

| case | expected | go-jwx | go-gojose | java-nimbus | py-jwcrypto | rs-jwtsimple | node-jose | description |
|---|---|---|---|---|---|---|---|---|
| C0 | accept | A | A | A | A | A | A | valid ML-DSA-65 token (control) |
| N01 | reject | R | R | R | R | R | R | token is ML-DSA-44 (own valid signature); verifier allows only ML-DSA-65 with a 65 key |
| N02 | reject | R | R | R | R | R | R | header says ML-DSA-65 but signed with an ML-DSA-44 key; verifier given that 44 key (JWK alg ML-DSA-44) and allows ML-DSA-65 |
| N03 | reject | R | R | R | R | R | R | alg "none", empty signature |
| N04 | reject | R | R | R | R | R | R | ES256 token signed by an EC P-256 key |
| N05 | reject | R | R | R | R | R | R | header says ES256 but the signature is ML-DSA-65 by the right key |
| N06 | reject | R | R | R | R | R | R | one bit flipped in the middle of the signature |
| N07 | reject | R | R | R | R | R | R | signature truncated by one byte |
| N08 | reject | R | R | R | R | R | R | one zero byte appended to the signature |
| N09 | reject | R | R | R | R | R | R | payload changed after signing (sub: svc-a -> svc-admin) |
| N10 | reject | R | R | R | R | R | R | signed with non-empty ML-DSA context string "jose" |
| N11 | either | R | R | R | A | R | A | duplicate alg members, last one is ML-DSA-65 (correct) |
| N12 | reject | R | R | R | R | R | R | duplicate alg members, first one is ML-DSA-65, last one is ML-DSA-44 |
| N13 | reject | R | R | R | R | R | R | crit lists an unknown header parameter |
| N14 | reject | **A!** | R | **A!** | R | R | R | signature encoded with standard base64 (+ and /) instead of base64url |
| N15 | reject | R | R | R | R | R | R | signed by an attacker key that is embedded in the header ("jwk"); verifier has the real key |
| N16 | either | A | A | A | A | R | A | empty payload, valid signature |
| N17 | either | A | A | A | A | R | A | 1 MiB payload, valid signature |
| K01 | reject | R | R | R | R | R | R | pre-RFC key type kty "ML-DSA" (drafts -02/-03) |
| K02 | reject | R | R | R | R | R | R | AKP public key without alg |
| K03 | either | A | R | R | A | R | R | AKP public key one byte short |
| K04 | either | A | R | R | A | R | R | alg ML-DSA-65 with an ML-DSA-44-sized public key |
| K05 | either | R | R | R | A | R | R | OKP-style key (kty OKP, crv ML-DSA-65, x = public key) |
| K03v | reject | R | R | R | R | R | R | verify the valid C0 token with the one-byte-short public key (K03) |
| K04v | reject | R | R | R | R | R | R | verify the N02 token (header ML-DSA-65, ML-DSA-44 signature) with the K04 key (alg ML-DSA-65, ML-DSA-44 public key) |
| K05v | reject | R | R | R | R | R | R | verify the valid C0 token with the OKP-style key (K05) |
| K06 | accept | A | A | A | A | A | A | valid AKP public key with extra unknown members |
| K07 | reject | R | R | R | R | R | R | priv holds the 4032-byte expanded private key instead of the 32-byte seed |
| K08 | reject | R | R | R | R | R | R | priv is a 31-byte seed |
| K09 | either | R | R | R | A | R | R | priv seed and pub belong to different key pairs |
| K10 | reject | R | R | R | R | R | R | private key in a draft-06 "seed" member, no priv |

## Deviations (2)

- N14 / go-jwx: accept – signature encoded with standard base64 (+ and /) instead of base64url ()
- N14 / java-nimbus: accept – signature encoded with standard base64 (+ and /) instead of base64url ()

## Error classes of rejections

| impl | algorithm | header | key | signature | format | size | runtime |
|---|---|---|---|---|---|---|---|
| go-jwx | 4 | 3 | 11 | 6 | 0 | 0 | 0 |
| go-gojose | 4 | 3 | 12 | 7 | 1 | 0 | 0 |
| java-nimbus | 3 | 5 | 13 | 5 | 0 | 0 | 0 |
| py-jwcrypto | 5 | 1 | 4 | 10 | 1 | 0 | 1 |
| rs-jwtsimple | 4 | 4 | 13 | 5 | 2 | 1 | 0 |
| node-jose | 6 | 1 | 12 | 7 | 0 | 0 | 0 |
