# Harness protocol

Every implementation is wrapped by a command-line program that takes a job file and
writes one JSON result line per job:

```
<program> JOBS.json RESULTS.jsonl
```

`JOBS.json` is `{"jobs": [ ... ]}`. Each job has an `id`, an `op` and op-specific fields.
All paths are absolute.

| op | fields | effect | `value` on success |
|---|---|---|---|
| `keygen` | `alg`, `out_priv`, `out_pub` | generate a key pair; write private and public JWK as produced by the library | – |
| `sign` | `alg`, `priv`, `payload`, `out` | read private JWK and payload bytes; write a compact JWS with protected header `{"alg": alg, "typ": "JWT"}` where the API allows it | – |
| `verify` | `alg`, `pub`, `token` | verify a compact JWS with the public JWK, accepting only `alg` | payload as UTF-8 text |
| `import_pub` | `alg`, `jwk` | parse a public JWK through the library's JWK API | notes, if any |
| `thumbprint` | `jwk` | RFC 7638 SHA-256 JWK thumbprint, base64url | thumbprint |

Result line: `{"id": ..., "ok": true|false, "error": null|"Type: message", "value": ...}`.
An implementation must not stop on a failed job; it records the error and continues.

`sign` and `verify` use the library's JWS API, not its JWT API, so that the RFC 9964
examples (whose payload is not JSON) can be processed. The one exception is Rust
`jwt-simple`, which only offers a JWT API: its `sign` sends the payload as custom claims
and adds `iat`/`exp`/`nbf`, and its `verify` returns the claims as JSON.
