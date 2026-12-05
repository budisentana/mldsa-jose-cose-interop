"""Run test blocks T0 (RFC 9964 examples), T1 (key import, thumbprints, private-key
reuse) and T2 (cross-implementation token verification) for the JOSE implementations.

Usage: python driver/run_t0_t2.py [RUN_NAME]
Build the CLIs first with scripts/build.sh. Results go to results/<RUN_NAME>/.
"""
import base64
import csv
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]

# Fixed claims for T2; exp is far in the future so expiry never interferes.
CLAIMS = {"iss": "interop-driver", "sub": "svc-a", "aud": "svc-b",
          "iat": 1764892800, "exp": 4102444800, "jti": "t2"}


def java_cmd():
    cp = (ROOT / "java" / "cp.txt").read_text().strip()
    return ["java", "-cp", f"{ROOT}/java/target/classes:{cp}", "interop.Cli"]


IMPLS = {
    "go-jwx":       {"lang": "Go",     "lib": "lestrrat-go/jwx v4.7.1",  "kind": "native",
                     "cmd": lambda: [str(ROOT / "go/bin/cli"), "-impl", "jwx"]},
    "go-gojose":    {"lang": "Go",     "lib": "go-jose v4.1.9",          "kind": "native",
                     "cmd": lambda: [str(ROOT / "go/bin/cli"), "-impl", "gojose"]},
    "java-nimbus":  {"lang": "Java",   "lib": "Nimbus 10.11 + BC 1.87",  "kind": "adapter",
                     "cmd": java_cmd},
    "py-jwcrypto":  {"lang": "Python", "lib": "jwcrypto 1.6.3",          "kind": "native",
                     "cmd": lambda: [str(ROOT / "python/.venv/bin/python"), str(ROOT / "python/cli.py")]},
    "rs-jwtsimple": {"lang": "Rust",   "lib": "jwt-simple 0.15.1",       "kind": "native",
                     "cmd": lambda: [str(ROOT / "rust/target/release/cli")]},
    "node-jose":    {"lang": "Node",   "lib": "jose 6.2.19",             "kind": "native",
                     "cmd": lambda: [str(ROOT / "node/node_modules/.bin/node"), str(ROOT / "node/cli.mjs")]},
}


def b64d(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def ref_thumbprint(jwk):
    """RFC 7638 thumbprint for an AKP key: members alg, kty, pub (RFC 9964 Section 6)."""
    canon = json.dumps({"alg": jwk["alg"], "kty": jwk["kty"], "pub": jwk["pub"]},
                       separators=(",", ":"), sort_keys=True)
    return base64.urlsafe_b64encode(hashlib.sha256(canon.encode()).digest()).rstrip(b"=").decode()


def run_batch(impl, jobs, out_dir, tag):
    jobs_path = out_dir / "jobs" / f"{tag}-{impl}.json"
    res_path = out_dir / "raw" / f"{tag}-{impl}.jsonl"
    jobs_path.write_text(json.dumps({"jobs": jobs}, indent=1))
    t = time.time()
    p = subprocess.run(IMPLS[impl]["cmd"]() + [str(jobs_path), str(res_path)],
                       capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"{impl} {tag} failed (exit {p.returncode}):\n{p.stderr[-2000:]}")
    results = {}
    for line in res_path.read_text().splitlines():
        r = json.loads(line)
        results[r["id"]] = r
    missing = [j["id"] for j in jobs if j["id"] not in results]
    if missing:
        sys.exit(f"{impl} {tag}: no result for {missing[:3]}")
    print(f"  {tag:6s} {impl:13s} {len(jobs):4d} jobs  {time.time() - t:5.1f}s")
    return results


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def payload_ok(value, expected_bytes):
    """True if a verifier returned the signed payload (or, for JWT-only APIs, its claims)."""
    if value is None:
        return False
    if value == expected_bytes.decode("utf-8"):
        return True
    try:
        exp, got = json.loads(expected_bytes), json.loads(value)
    except ValueError:
        return False
    return all(got.get(k) == exp.get(k) for k in ("iss", "sub", "aud", "jti") if k in exp)


def main():
    run = sys.argv[1] if len(sys.argv) > 1 else time.strftime("run-%Y%m%d-%H%M")
    out = ROOT / "results" / run
    for d in ("jobs", "raw", "keys", "tokens", "vectors"):
        (out / d).mkdir(parents=True, exist_ok=True)
    impls = list(IMPLS)

    claims_path = out / "claims.json"
    claims_bytes = json.dumps(CLAIMS, separators=(",", ":")).encode()
    claims_path.write_bytes(claims_bytes)

    # RFC 9964 Appendix A.1 vectors: public JWK, private JWK, JWS and payload
    rfc = {}
    for alg in ALGS:
        v = json.loads((ROOT / "vectors/rfc9964" / f"jose-{alg}.json").read_text())
        pub = {k: v["jwk"][k] for k in ("kid", "kty", "alg", "pub")}
        paths = {"pub": out / "vectors" / f"{alg}.pub.json", "priv": out / "vectors" / f"{alg}.priv.json",
                 "jws": out / "vectors" / f"{alg}.jws"}
        paths["pub"].write_text(json.dumps(pub))
        paths["priv"].write_text(json.dumps(v["jwk"]))
        paths["jws"].write_text(v["jws"])
        rfc[alg] = {"paths": paths, "kid": v["jwk"]["kid"], "payload": b64d(v["jws"].split(".")[1])}

    def key_path(owner, alg, kind):
        return out / "keys" / owner / f"{alg}.{kind}.json"

    def tok_path(*parts):
        p = out / "tokens" / Path(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    # ---- phase 1: own keys, own tokens, T0 ----
    print("phase 1: keygen, sign, RFC 9964 examples")
    p1 = {}
    for im in impls:
        (out / "keys" / im).mkdir(exist_ok=True)
        jobs = []
        for alg in ALGS:
            jobs += [
                {"id": f"keygen|{alg}", "op": "keygen", "alg": alg,
                 "out_priv": str(key_path(im, alg, "priv")), "out_pub": str(key_path(im, alg, "pub"))},
                {"id": f"sign|{alg}", "op": "sign", "alg": alg, "priv": str(key_path(im, alg, "priv")),
                 "payload": str(claims_path), "out": str(tok_path("self", im, f"{alg}.jws"))},
                {"id": f"t0-import|{alg}", "op": "import_pub", "alg": alg, "jwk": str(rfc[alg]["paths"]["pub"])},
                {"id": f"t0-thumb|{alg}", "op": "thumbprint", "jwk": str(rfc[alg]["paths"]["pub"])},
                {"id": f"t0-verify|{alg}", "op": "verify", "alg": alg, "pub": str(rfc[alg]["paths"]["pub"]),
                 "token": str(rfc[alg]["paths"]["jws"])},
                {"id": f"t0-sign|{alg}", "op": "sign", "alg": alg, "priv": str(rfc[alg]["paths"]["priv"]),
                 "payload": str(claims_path), "out": str(tok_path("rfckey", im, f"{alg}.jws"))},
            ]
        p1[im] = run_batch(im, jobs, out, "p1")

    # ---- phase 2: every implementation against every other one's keys and tokens ----
    print("phase 2: cross import, thumbprint, verify, private-key reuse")
    p2 = {}
    for v in impls:
        jobs = []
        for s in impls:
            for alg in ALGS:
                pub, priv = key_path(s, alg, "pub"), key_path(s, alg, "priv")
                jobs += [
                    {"id": f"import|{s}|{alg}", "op": "import_pub", "alg": alg, "jwk": str(pub)},
                    {"id": f"thumb|{s}|{alg}", "op": "thumbprint", "jwk": str(pub)},
                    {"id": f"verify|{s}|{alg}", "op": "verify", "alg": alg, "pub": str(pub),
                     "token": str(tok_path("self", s, f"{alg}.jws"))},
                    {"id": f"xsign|{s}|{alg}", "op": "sign", "alg": alg, "priv": str(priv),
                     "payload": str(claims_path), "out": str(tok_path("xpriv", s, v, f"{alg}.jws"))},
                    {"id": f"rfcverify|{s}|{alg}", "op": "verify", "alg": alg,
                     "pub": str(rfc[alg]["paths"]["pub"]), "token": str(tok_path("rfckey", s, f"{alg}.jws"))},
                ]
        p2[v] = run_batch(v, jobs, out, "p2")

    # ---- phase 3: key owners verify tokens signed with their private key elsewhere ----
    print("phase 3: owners verify tokens made with their exported private keys")
    p3 = {}
    for o in impls:
        jobs = [{"id": f"own|{v}|{alg}", "op": "verify", "alg": alg, "pub": str(key_path(o, alg, "pub")),
                 "token": str(tok_path("xpriv", o, v, f"{alg}.jws"))}
                for v in impls for alg in ALGS if p2[v][f"xsign|{o}|{alg}"]["ok"]]
        p3[o] = run_batch(o, jobs, out, "p3") if jobs else {}

    # ---- tables ----
    t0 = []
    for im in impls:
        for alg in ALGS:
            r = p1[im]
            rfc_signed_ok = sum(p2[v][f"rfcverify|{im}|{alg}"]["ok"] for v in impls) if r[f"t0-sign|{alg}"]["ok"] else 0
            t0.append({
                "impl": im, "alg": alg,
                "import_rfc_pub": r[f"t0-import|{alg}"]["ok"],
                "thumbprint_eq_rfc_kid": r[f"t0-thumb|{alg}"]["value"] == rfc[alg]["kid"],
                "verify_rfc_jws": r[f"t0-verify|{alg}"]["ok"],
                "rfc_payload_returned": r[f"t0-verify|{alg}"]["value"] == rfc[alg]["payload"].decode("utf-8"),
                "sign_with_rfc_priv": r[f"t0-sign|{alg}"]["ok"],
                "rfc_priv_tokens_verified_by": f"{rfc_signed_ok}/{len(impls)}",
                "errors": " | ".join(f"{k.split('|')[0]}: {r[k]['error']}" for k in
                                     (f"t0-import|{alg}", f"t0-thumb|{alg}", f"t0-verify|{alg}", f"t0-sign|{alg}")
                                     if r[k]["error"]),
            })
    write_csv(out / "t0_rfc9964.csv", t0)

    t1, t1p, t2 = [], [], []
    for v in impls:
        for s in impls:
            for alg in ALGS:
                r = p2[v]
                ref = ref_thumbprint(json.loads(key_path(s, alg, "pub").read_text()))
                t1.append({"importer": v, "key_owner": s, "alg": alg,
                           "import_ok": r[f"import|{s}|{alg}"]["ok"],
                           "thumbprint_ok": r[f"thumb|{s}|{alg}"]["value"] == ref,
                           "import_note": r[f"import|{s}|{alg}"]["value"] or "",
                           "error": r[f"import|{s}|{alg}"]["error"] or r[f"thumb|{s}|{alg}"]["error"] or ""})
                vr = r[f"verify|{s}|{alg}"]
                t2.append({"signer": s, "verifier": v, "alg": alg, "verify_ok": vr["ok"],
                           "payload_ok": payload_ok(vr["value"], claims_bytes), "error": vr["error"] or ""})
                xs = r[f"xsign|{s}|{alg}"]
                own = p3[s].get(f"own|{v}|{alg}")
                t1p.append({"key_owner": s, "signer_using_owner_priv": v, "alg": alg, "sign_ok": xs["ok"],
                            "owner_verifies": bool(own and own["ok"]),
                            "error": xs["error"] or (own and own["error"]) or ""})
    write_csv(out / "t1_import.csv", t1)
    write_csv(out / "t1_private_key_reuse.csv", t1p)
    write_csv(out / "t2_verify.csv", t2)

    # key and token formats as produced by each implementation
    fmt = []
    for im in impls:
        for alg in ALGS:
            priv = json.loads(key_path(im, alg, "priv").read_text())
            pub = json.loads(key_path(im, alg, "pub").read_text())
            tok = tok_path("self", im, f"{alg}.jws").read_text().strip()
            h, p, s = tok.split(".")
            fmt.append({"impl": im, "alg": alg,
                        "priv_jwk_members": ",".join(sorted(priv)),
                        "pub_jwk_members": ",".join(sorted(pub)),
                        "priv_bytes": len(b64d(priv["priv"])), "pub_bytes": len(b64d(pub["pub"])),
                        "header": b64d(h).decode(), "payload_claims": ",".join(json.loads(b64d(p))),
                        "sig_bytes": len(b64d(s)), "token_chars": len(tok)})
    write_csv(out / "formats.csv", fmt)

    # summary
    def matrix(rows, rk, ck, ok):
        lines = ["| " + rk + " \\ " + ck + " | " + " | ".join(impls) + " |",
                 "|---" * (len(impls) + 1) + "|"]
        for a in impls:
            cells = []
            for b in impls:
                sel = [r for r in rows if r[rk] == a and r[ck] == b]
                n = sum(ok(r) for r in sel)
                cells.append(f"{n}/{len(sel)}")
            lines.append(f"| {a} | " + " | ".join(cells) + " |")
        return "\n".join(lines)

    env = {"run": run, "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "machine": platform.platform(), "cpus": os.cpu_count(),
           "impls": {k: {kk: vv for kk, vv in v.items() if kk != "cmd"} for k, v in IMPLS.items()}}
    (out / "env.json").write_text(json.dumps(env, indent=2))

    t0_ok = sum(all(r[k] is True for k in ("import_rfc_pub", "thumbprint_eq_rfc_kid", "verify_rfc_jws",
                                            "rfc_payload_returned", "sign_with_rfc_priv")) for r in t0)
    md = [f"# Results {run}", "",
          "Cells count passing parameter sets (ML-DSA-44/65/87).", "",
          f"## T0 – RFC 9964 Appendix A.1: {t0_ok}/{len(t0)} implementation×alg rows pass every check", "",
          "See `t0_rfc9964.csv`.", "",
          "## T1 – public JWK import + RFC 7638 thumbprint (importer rows, key owner columns)", "",
          matrix(t1, "importer", "key_owner", lambda r: r["import_ok"] and r["thumbprint_ok"]), "",
          "## T1 – private JWK reuse (key owner rows, signer columns; owner verifies the result)", "",
          matrix(t1p, "key_owner", "signer_using_owner_priv", lambda r: r["sign_ok"] and r["owner_verifies"]), "",
          "## T2 – token verification (signer rows, verifier columns)", "",
          matrix(t2, "signer", "verifier", lambda r: r["verify_ok"] and r["payload_ok"]), ""]
    fails = [r for r in t0 if r["errors"]] + [r for r in t1 + t1p + t2 if r.get("error")]
    md += ["## Failures", ""]
    seen = set()
    for r in fails:
        key = (r.get("impl") or r.get("importer") or r.get("verifier") or r.get("signer_using_owner_priv"),
               (r.get("errors") or r.get("error"))[:160])
        if key not in seen:
            seen.add(key)
            md.append(f"- **{key[0]}**: {key[1]}")
    (out / "summary.md").write_text("\n".join(md) + "\n")
    print((out / "summary.md").read_text())


if __name__ == "__main__":
    main()
