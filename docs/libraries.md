# ML-DSA support in JOSE/COSE libraries (survey of 2026-12-05)

Reference specification: RFC 9964, *ML-DSA for JOSE and COSE* (May 2026).
JOSE `alg` values `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`; COSE `alg` values -48, -49, -50;
key type `AKP` (JOSE `"AKP"`, COSE `kty` 7) with `pub` and a 32-byte seed in `priv`.

Method: install the latest release of each library, search its source for ML-DSA / AKP
identifiers, then try to sign and verify an ML-DSA token through its public API
(`*/env_check*` in this repository). A library counts as **native** only if its own API
signs and verifies ML-DSA tokens without user-written crypto glue.

## JOSE (JWS / JWT)

| Language | Library | Version | ML-DSA | ML-DSA backend | AKP JWK | Role in study |
|---|---|---|---|---|---|---|
| Go | lestrrat-go/jwx | v4.7.1 | native, only when built with Go >= 1.27 | Go stdlib `crypto/mldsa` | yes | implementation |
| Go | go-jose/go-jose | v4.1.9 | native, only when built with Go >= 1.27 (stub otherwise) | Go stdlib `crypto/mldsa` | yes | implementation |
| Go | golang-jwt/jwt | v5.4.0 | none | – | – | readiness only |
| Java | Nimbus JOSE+JWT | 10.11 | none (on vendor roadmap) | – | – | adapter over Bouncy Castle 1.87 |
| Java | jose4j | 0.9.7 | none | – | – | readiness only |
| Java | jjwt | 0.13.0 | none | – | – | readiness only |
| Java | auth0 java-jwt | 4.6.2 | none | – | – | readiness only |
| Python | jwcrypto | 1.6.3 | native | pyca/cryptography 51.0.1 (OpenSSL) | yes | implementation |
| Python | PyJWT | 2.15.1 | none | – | – | readiness only |
| Python | joserfc | 1.8.0 | none | – | – | readiness only |
| Python | python-jose | 3.5.0 | none | – | – | readiness only |
| Rust | jwt-simple | 0.15.1 | native | BoringSSL (`boring` 5.6.1, feature `mldsa`) | yes | implementation |
| Rust | jsonwebtoken | 12.0.0 | none (`AKP` parsed only as an unknown key type) | – | – | readiness only |
| Rust | josekit | 0.11.1 | none | – | – | readiness only |
| Node | jose (panva) | 6.2.19 | native, needs a runtime with ML-DSA in WebCrypto (Node 26.14.0 used) | Node WebCrypto (OpenSSL) | yes | implementation |

## COSE (COSE_Sign1 / CWT)

| Language | Library | Version | ML-DSA | ML-DSA backend | AKP COSE_Key | Role in study |
|---|---|---|---|---|---|---|
| Go | veraison/go-cose | v1.3.0 | none (`-49`: "algorithm not supported"; `Key` rejects kty 7) | – | – | adapter over `crypto/mldsa` |
| Java | cose-java | 1.1.0 | none | – | – | not covered (see test matrix) |
| Python | python-cwt | 4.0.0 | none (`Unsupported or unknown kty(1): 7`) | – | – | readiness only |
| Python | pycose | 1.1.0 | none (unhandled `KeyError: 7` on an AKP COSE_Key; key classes hard-coded) | – | – | readiness only; T4 uses a reference implementation (cbor2 + pyca) |
| Rust | coset | 0.4.2 | codepoints and AKP key structure; crypto supplied by caller | RustCrypto `ml-dsa` 0.1.2 | yes | implementation (structural) |
| Node | @ldclabs/cose-ts | 1.8.0 | native | @noble/post-quantum 0.7.1 (pure JS) | yes | implementation |
| Node | @transmute/cose | 0.3.0 | none | – | – | readiness only |
| Node | @auth0/cose | 1.0.2 | none | – | – | readiness only |
| Node | cose-js | 0.10.0 | none | – | – | readiness only |

## Observations to follow up

- Go support depends on the toolchain: the same jwx/go-jose release has ML-DSA under Go 1.27 and none under older Go.
- Node `jose` support depends on the runtime: Node 22 has no ML-DSA in WebCrypto.
- `@transmute/cose` 0.3.0 has a "requested" codepoint table that maps COSE alg `-48` to `ESP384`; RFC 9964 assigns `-48` to ML-DSA-44.
- No mainstream Java JOSE or COSE library supports ML-DSA; Java needs an adapter.
- ML-DSA backends differ across implementations (OpenSSL, Go stdlib, BoringSSL, RustCrypto, noble, Bouncy Castle), so cross-language tests also cross independent ML-DSA implementations.

## Toolchains

| Toolchain | Version |
|---|---|
| Python | 3.13.18 |
| Node | 26.14.0 (npm package `node`, pinned in `node/package.json`) |
| Go | 1.27.4 (`toolchain` line in `go/go.mod`) |
| Rust | 1.97.0 |
| Java | OpenJDK 21.0.13, Maven 3.9.11 |
