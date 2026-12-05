# T5 sign/verify latency (secondary), run-20261205

Intel(R) Xeon(R) Processor, 2 vCPU (KVM). N=1000 timed operations per op after 1000 warm-up operations, 5 repetitions in fresh processes. Median of the per-repetition medians; p95 over all samples; spread = (max − min) / median of the repetition medians.

**Limitation:** shared 2-vCPU cloud VM without CPU-frequency control; values compare libraries on one machine and are not absolute ML-DSA costs. Rust jwt-simple times its JWT API (claims creation and validation included); the others time JWS sign/verify.

## sign (µs)

| impl | ML-DSA-44 median (p95) | ML-DSA-65 median (p95) | ML-DSA-87 median (p95) | × fastest (ML-DSA-65) | spread % (65) |
|---|---|---|---|---|---|
| go-jwx | 377.1 (1029.3) | 636.0 (1707.3) | 766.3 (1885.6) | 3.07 | 11.2 |
| go-jwx-rawkey | 236.9 (829.3) | 416.0 (1415.1) | 471.3 (1590.4) | 2.01 | 4.9 |
| go-gojose | 236.1 (869.7) | 410.0 (1511.2) | 466.5 (1550.2) | 1.98 | 4.0 |
| java-nimbus | 363.1 (409.1) | 250.4 (301.3) | 394.2 (454.2) | 1.21 | 5.3 |
| py-jwcrypto | 156.9 (324.7) | 208.4 (498.5) | 241.3 (534.4) | 1.01 | 2.1 |
| rs-jwtsimple | 122.9 (375.3) | 207.0 (617.8) | 249.7 (675.7) | 1.0 | 0.5 |
| node-jose | 358.4 (1066.0) | 611.0 (1724.1) | 673.2 (1797.2) | 2.95 | 13.4 |

## verify (µs)

| impl | ML-DSA-44 median (p95) | ML-DSA-65 median (p95) | ML-DSA-87 median (p95) | × fastest (ML-DSA-65) | spread % (65) |
|---|---|---|---|---|---|
| go-jwx | 95.8 (114.8) | 149.3 (186.4) | 238.2 (268.8) | 2.1 | 0.6 |
| go-jwx-rawkey | 95.9 (114.6) | 149.7 (175.5) | 238.8 (269.2) | 2.11 | 0.6 |
| go-gojose | 110.1 (165.5) | 168.7 (207.3) | 266.0 (314.6) | 2.37 | 0.8 |
| java-nimbus | 99.5 (137.4) | 150.3 (175.9) | 236.6 (287.0) | 2.11 | 2.2 |
| py-jwcrypto | 85.6 (112.9) | 100.8 (162.4) | 125.2 (167.6) | 1.42 | 45.9 |
| rs-jwtsimple | 46.0 (60.7) | 71.1 (86.5) | 108.2 (125.5) | 1.0 | 1.6 |
| node-jose | 122.0 (171.7) | 165.6 (251.0) | 237.8 (387.9) | 2.33 | 15.0 |

