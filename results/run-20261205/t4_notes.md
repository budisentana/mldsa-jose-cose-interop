# Notes on T4 (COSE), run-20261205

Four COSE_Sign1 implementations, three parameter sets, plus 19 COSE-specific negative
cases for ML-DSA-65. Overview: `t4_summary.md`; data: `t4_*.csv`.

| Name | What it is | Kind |
|---|---|---|
| node-cosets | @ldclabs/cose-ts 1.8.0 (ML-DSA from @noble/post-quantum 0.7.1) | native library |
| rs-coset | coset 0.4.2 structures + RustCrypto ml-dsa 0.1.2 signing callbacks | library structures, caller crypto |
| go-cose | veraison/go-cose v1.3.0 messages + custom Signer/Verifier over Go crypto/mldsa; AKP keys decoded with fxamacker/cbor | adapter |
| py-ref | COSE_Sign1 written for this study with cbor2 6.3.0 + pyca/cryptography 51.0.1 | reference, not a library |

## Readiness

- pycose 1.1.0 fails on the RFC 9964 COSE_Key with an unhandled `KeyError: 7`; its message
  classes accept only its four built-in key classes.
- python-cwt 4.0.0: `Unsupported or unknown kty(1): 7`.
- go-cose v1.3.0 `Key.UnmarshalCBOR`: `unknown key type value 7`; no ML-DSA signer.
- coset 0.4.2 has the ML-DSA algorithm values, the AKP key type and a public-key builder,
  but no private-key builder and no cryptography.
- cose-ts 1.8.0 is the only library tested that implements RFC 9964 for COSE end to end.

## Interoperability

- RFC 9964 Appendix A.2: 12/12. All four import the RFC public keys, verify the RFC
  COSE_Sign1 examples, and sign with the RFC seed keys in a way all four verify.
- Public COSE_Key import, private COSE_Key reuse and COSE_Sign1 verification: 48/48 each.
- All four produce byte-identical encodings for the same content: COSE_Key labels
  `1, 3, -1, -2`, protected header `a1013830` (`{1: -49}`), tagged COSE_Sign1 (tag 18), and
  1,997-byte private / 1,962-byte public ML-DSA-65 keys.

## Negative cases

All four reject tampered signatures, changed payloads, a non-empty ML-DSA context string,
a wrong external AAD, the wrong CBOR tag, duplicate protected-header labels, cross-parameter-
set messages and keys, OKP-style and alg-less keys, text-string public keys, expanded private
keys and mismatched `pub`/`priv` pairs. All accept untagged COSE_Sign1 (D1).

Differences:

- **Unknown `crit` labels (M06, M11): go-cose accepts.** go-cose's `Sign1Message.Verify`
  checks that `crit` is well-formed but does not reject labels the application does not
  understand; RFC 9052 §3.1 requires rejection. go-cose offers `ProtectedHeader.Critical()`
  for the application to check, as Nimbus does for JOSE. cose-ts fails closed by default.
  coset also leaves `crit` to the caller; the Rust harness performs the check, and coset's
  strict label decoding already rejects the unassigned label 99 (M11) at parse time.
- **`alg` only in the unprotected header (M02): cose-ts accepts**, the other three reject.
  RFC 9052 §3.1 requires `alg` to be authenticated only where changing it is an attack
  vector, so both behaviours are permitted; with ML-DSA keys bound to one parameter set
  (RFC 9964 `alg` is required on AKP keys), the unprotected `alg` cannot select a different
  algorithm for the same key.
- **Mismatched `pub`/`priv` (CK06):** all four refuse to sign. cose-ts cites RFC 9964 §7.4
  in its error message.
