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

## Running the tests

```sh
./scripts/build.sh                      # build every harness CLI
python3 driver/run_t0_t2.py RUN_NAME    # T0 (RFC 9964 examples), T1, T2
python/.venv/bin/python driver/run_t3.py RUN_NAME   # T3 negative cases
python/.venv/bin/python driver/run_t4.py RUN_NAME   # T4 COSE
python/.venv/bin/python driver/run_t5.py RUN_NAME   # T5 sign/verify latency (secondary)
```

Results go to `results/RUN_NAME/`: CSV files per test block, `formats.csv`, `env.json`,
`summary.md` and `t3_`/`t4_`/`t5_summary.md`. T3–T5 artifacts are regenerated from fixed seeds and not
kept in git. The harness protocol is described in `docs/cli-protocol.md`; the RFC 9964
examples in `vectors/rfc9964/` were extracted with `driver/extract_rfc9964.py`.

## Quick check

```sh
./scripts/check_env.sh
```

Every sign/verify line should report `verify=true`. Two results are expected negatives
(see `docs/libraries.md`): go-cose reports `native: false` for ML-DSA, and Java reports
`nimbus-native=false`.

## License

The code in this repository is released under the MIT License (see `LICENSE`). The RFC 9964 test vectors in `vectors/rfc9964/` are taken from RFC 9964 and remain under the IETF Trust license that applies to RFC text and code.
