# T4 COSE results, run-20261205

Implementations: go-cose = go-cose v1.3.0 + crypto/mldsa (adapter); py-ref = cbor2 6.3.0 + pyca 51.0.1 (reference); rs-coset = coset 0.4.2 + ml-dsa 0.1.2; node-cosets = @ldclabs/cose-ts 1.8.0

## RFC 9964 Appendix A.2: 12/12 implementation×alg rows pass every check

## Public COSE_Key import (importer rows, key owner columns)

| importer \ key_owner | go-cose | py-ref | rs-coset | node-cosets |
|---|---|---|---|---|
| go-cose | 3/3 | 3/3 | 3/3 | 3/3 |
| py-ref | 3/3 | 3/3 | 3/3 | 3/3 |
| rs-coset | 3/3 | 3/3 | 3/3 | 3/3 |
| node-cosets | 3/3 | 3/3 | 3/3 | 3/3 |

## Private COSE_Key reuse (key owner rows, signer columns; owner verifies)

| key_owner \ signer_using_owner_priv | go-cose | py-ref | rs-coset | node-cosets |
|---|---|---|---|---|
| go-cose | 3/3 | 3/3 | 3/3 | 3/3 |
| py-ref | 3/3 | 3/3 | 3/3 | 3/3 |
| rs-coset | 3/3 | 3/3 | 3/3 | 3/3 |
| node-cosets | 3/3 | 3/3 | 3/3 | 3/3 |

## COSE_Sign1 verification (signer rows, verifier columns)

| signer \ verifier | go-cose | py-ref | rs-coset | node-cosets |
|---|---|---|---|---|
| go-cose | 3/3 | 3/3 | 3/3 | 3/3 |
| py-ref | 3/3 | 3/3 | 3/3 | 3/3 |
| rs-coset | 3/3 | 3/3 | 3/3 | 3/3 |
| node-cosets | 3/3 | 3/3 | 3/3 | 3/3 |

## COSE negative cases (ML-DSA-65)

A = accepted, R = rejected, **!** = differs from the expected outcome.

| case | expected | go-cose | py-ref | rs-coset | node-cosets | description |
|---|---|---|---|---|---|---|
| D0 | accept | A | A | A | A | valid tagged COSE_Sign1 (control) |
| D1 | either | A | A | A | A | valid untagged COSE_Sign1 |
| M01 | reject | R | R | R | R | protected alg -48 (ML-DSA-44, own valid signature); verifier allows only -49 |
| M02 | either | R | R | R | A | alg only in the unprotected header (empty protected header) |
| M03 | reject | R | R | R | R | one bit flipped in the signature |
| M04 | reject | R | R | R | R | signature truncated by one byte |
| M05 | reject | R | R | R | R | payload changed after signing |
| M06 | reject | **A!** | R | R | R | crit lists an unknown private-use protected header label (-65537) |
| M07 | reject | R | R | R | R | signed with non-empty ML-DSA context string "cose" |
| M08 | reject | R | R | R | R | signed with external AAD "other-aad"; verifier uses empty AAD |
| M09 | reject | R | R | R | R | valid COSE_Sign1 under CBOR tag 17 (COSE_Mac0) |
| M10 | reject | R | R | R | R | protected header with duplicate label 1 (-49 then -17) |
| M11 | reject | **A!** | R | R | R | crit lists an unassigned protected header label (99) |
| CK01 | reject | R | R | R | R | OKP-style key (kty 1, crv label -1 = alg, x = public key) |
| CK02 | reject | R | R | R | R | AKP COSE_Key without alg |
| CK03 | reject | R | R | R | R | verify D0 with alg -49 key holding an ML-DSA-44 public key |
| CK04 | reject | R | R | R | R | public key given as a text string instead of a byte string |
| CK05 | reject | R | R | R | R | priv holds the 4032-byte expanded private key |
| CK06 | either | R | R | R | R | priv seed and pub from different key pairs |

Deviations: 2

- M06 / go-cose: accept – crit lists an unknown private-use protected header label (-65537)
- M11 / go-cose: accept – crit lists an unassigned protected header label (99)

## Failures (interop part)

None.
