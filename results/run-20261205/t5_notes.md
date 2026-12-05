# Notes on T5 (sign/verify latency, secondary), run-20261205

Seven benchmark entries (six implementations, jwx timed twice), three parameter sets,
identical keys (fixed seeds) and payload. 1,000 warm-up and 1,000 timed operations per op,
5 repetitions in fresh processes, implementation order rotated. Table: `t5_summary.md`;
data: `t5_speed.csv`; machine: `t5_env.json`.

**Limitation.** Shared 2-vCPU KVM cloud VM (Intel Xeon), no control over CPU frequency or
co-tenants. The values compare libraries on one machine; they are not absolute ML-DSA costs
and should not be compared with numbers from other hardware. Run-to-run spread of the
repetition medians for ML-DSA-65 (all parameter sets: sign ≤ 15.7 %): verify ≤ 2.2 % except where a single repetition was disturbed
(jwcrypto repetition 3 was about 45 % slower for ML-DSA-65/87 verify, Node repetition 5 about
13 % slower; the median of five repetitions is unaffected), sign ≤ 13.4 % (ML-DSA signing
uses rejection sampling, so individual signing times vary widely and sign p95 is 2–4× the
median). Per-repetition samples: `t5_samples.json.gz`.

## Main observations (ML-DSA-65 medians)

- **Verify:** 71 µs (Rust jwt-simple) to 169 µs (go-jose), a 2.4× range. The four
  implementations on Go stdlib, Bouncy Castle and Node/OpenSSL 3.5 cluster at 149–169 µs;
  jwcrypto (OpenSSL 4.1 via pyca) is at 101 µs.
- **Sign:** 207–208 µs (jwt-simple, jwcrypto) to 636 µs (jwx with a JWK key), a 3.1× range.

## Explanations checked

- **jwx signing with a `jwk.Key` rebuilds the ML-DSA key from the seed on every call.**
  `jws/mldsa.go` calls `mldsa.NewPrivateKey(params, seed)` and compares `pub` for each
  signature. A separate measurement on this machine: key expansion alone 202 µs, signing with
  a pre-built key 399 µs, both together 611 µs. Exporting the key once
  (`jwk.Export[*mldsa.PrivateKey]`) and signing with it (`go-jwx-rawkey`) gives 416 µs, the same
  as go-jose (410 µs), which uses the same Go stdlib code. Verification is not affected.
- **Node jose's signing cost is in Node's OpenSSL, not in jose.** On this machine
  `jose.CompactSign` 568 µs, WebCrypto `subtle.sign` 566 µs, synchronous `crypto.sign` 510 µs
  (Node 26.14.0, OpenSSL 3.5.9). pyca/cryptography 51.0.1 bundles OpenSSL 4.1.1, and
  jwcrypto signs in 208 µs. The ML-DSA backend version matters more than the JOSE layer.
- **Bouncy Castle 1.87 signs ML-DSA-44 more slowly than ML-DSA-65** (363 vs 250 µs). The order
  holds with the parameter sets timed in reverse and with 5,000 warm-up operations, and all
  other implementations are faster for ML-DSA-44 with the same key, so it is specific to
  Bouncy Castle and not a JIT warm-up artefact. Not investigated further.

## Not comparable

Rust jwt-simple is timed through its JWT API (creating and validating claims is included);
the others are timed through JWS sign/verify. Its lead is therefore not caused by doing less work.
