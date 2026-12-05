# mldsa-jose-cose-interop

Cross-language interoperability of post-quantum (ML-DSA, RFC 9964) JWT/JOSE and COSE
token libraries in Go, Java, Python, Rust and Node.

- `docs/libraries.md` – which libraries support ML-DSA, with versions and backends
- `docs/test-matrix.md` – research questions and test blocks
- `scripts/check_env.sh` – builds every language harness and runs its ML-DSA smoke check

## Layout

| Directory | Contents |
|---|---|
| `python/` | jwcrypto harness, pinned `requirements.txt` |
| `node/` | jose and cose-ts harness; Node itself is pinned as an npm dependency |
| `go/` | jwx, go-jose and go-cose harness; Go toolchain pinned in `go.mod` |
| `rust/` | jwt-simple and coset harness, `Cargo.lock` |
| `java/` | Nimbus JOSE+JWT with a Bouncy Castle ML-DSA adapter, Maven `pom.xml` |
| `docs/` | survey and study design |

## Requirements

Python 3.13, Go (the `go` command downloads toolchain 1.27.4 automatically), Rust 1.97,
JDK 21 with Maven 3.9, npm (Node 26.14.0 is installed from npm). The Rust build compiles
BoringSSL, so `cmake` and a C/C++ compiler are needed.

## Quick check

```sh
./scripts/check_env.sh
```

Every sign/verify line should report `verify=true`. Two results are expected negatives
(see `docs/libraries.md`): go-cose reports `native: false` for ML-DSA, and Java reports
`nimbus-native=false`.
