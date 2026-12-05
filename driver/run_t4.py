"""T4: COSE_Sign1 / AKP COSE_Key interoperability, RFC 9964 Appendix A.2 examples and
COSE-specific negative cases.

Usage: python/.venv/bin/python driver/run_t4.py RUN_NAME
Build the CLIs first with scripts/build.sh. Results go to results/RUN_NAME/t4_*.
Negative-case artifacts are made here with cbor2 and pyca/cryptography from fixed seeds.
"""
import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

import cbor2
from cryptography.hazmat.primitives.asymmetric import mldsa

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_t0_t2 import ROOT, write_csv  # noqa: E402
from run_t3 import KEYCLS, PUBCLS  # noqa: E402

ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
COSE_ALG = {"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50}

IMPLS = {
    "go-cose":     {"lang": "Go",     "lib": "go-cose v1.3.0 + crypto/mldsa (adapter)", "kind": "adapter",
                    "cmd": lambda: [str(ROOT / "go/bin/cosecli")]},
    "py-ref":      {"lang": "Python", "lib": "cbor2 6.3.0 + pyca 51.0.1 (reference)",   "kind": "reference",
                    "cmd": lambda: [str(ROOT / "python/.venv/bin/python"), str(ROOT / "python/cose_cli.py")]},
    "rs-coset":    {"lang": "Rust",   "lib": "coset 0.4.2 + ml-dsa 0.1.2",              "kind": "structural",
                    "cmd": lambda: [str(ROOT / "rust/target/release/cose_cli")]},
    "node-cosets": {"lang": "Node",   "lib": "@ldclabs/cose-ts 1.8.0",                  "kind": "native",
                    "cmd": lambda: [str(ROOT / "node/node_modules/.bin/node"), str(ROOT / "node/cose_cli.mjs")]},
}

# CWT claims (RFC 8392): iss, sub, aud, exp, iat, cti
CLAIMS = {1: "interop-driver", 2: "svc-a", 3: "svc-b", 4: 4102444800, 6: 1764892800, 7: b"t4"}


def run_batch(impl, jobs, out, tag):
    jp, rp = out / "jobs" / f"{tag}-{impl}.json", out / "raw" / f"{tag}-{impl}.jsonl"
    jp.write_text(json.dumps({"jobs": jobs}, indent=1))
    t = time.time()
    p = subprocess.run(IMPLS[impl]["cmd"]() + [str(jp), str(rp)], capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"{impl} {tag} failed (exit {p.returncode}):\n{p.stderr[-2000:]}")
    res = {json.loads(l)["id"]: json.loads(l) for l in rp.read_text().splitlines()}
    missing = [j["id"] for j in jobs if j["id"] not in res]
    if missing:
        sys.exit(f"{impl} {tag}: no result for {missing[:3]}")
    print(f"  {tag:6s} {impl:12s} {len(jobs):4d} jobs  {time.time() - t:5.1f}s")
    return res


def matrix(rows, rk, ck, ok, impls):
    lines = [f"| {rk} \\ {ck} | " + " | ".join(impls) + " |", "|---" * (len(impls) + 1) + "|"]
    for a in impls:
        cells = []
        for b in impls:
            sel = [r for r in rows if r[rk] == a and r[ck] == b]
            cells.append(f"{sum(ok(r) for r in sel)}/{len(sel)}")
        lines.append(f"| {a} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def main():
    run = sys.argv[1] if len(sys.argv) > 1 else time.strftime("run-%Y%m%d-%H%M")
    out = ROOT / "results" / run
    work = out / "t4-artifacts"
    for d in ("jobs", "raw", "t4-artifacts"):
        (out / d).mkdir(parents=True, exist_ok=True)
    impls = list(IMPLS)
    payload = cbor2.dumps(CLAIMS)
    payload_path = work / "claims.cbor"
    payload_path.write_bytes(payload)

    def p(*parts):
        q = work.joinpath(*parts)
        q.parent.mkdir(parents=True, exist_ok=True)
        return q

    # RFC 9964 Appendix A.2 examples
    rfc = {}
    for alg in ALGS:
        v = json.loads((ROOT / "vectors/rfc9964" / f"cose-{alg}.json").read_text())
        key = cbor2.loads(bytes.fromhex(v["key"]))
        pub = {k: val for k, val in key.items() if k != -2}
        p("rfc", f"{alg}.priv.cbor").write_bytes(bytes.fromhex(v["key"]))
        p("rfc", f"{alg}.pub.cbor").write_bytes(cbor2.dumps(pub))
        p("rfc", f"{alg}.sign1.cbor").write_bytes(bytes.fromhex(v["sign1"]))
        rfc[alg] = cbor2.loads(bytes.fromhex(v["sign1"])).value[2].hex()

    kp = lambda o, a, k: p("keys", o, f"{a}.{k}.cbor")  # noqa: E731

    print("T4 phase 1: keygen, sign, RFC 9964 A.2")
    p1 = {}
    for im in impls:
        jobs = []
        for a in ALGS:
            jobs += [
                {"id": f"keygen|{a}", "op": "keygen", "alg": a, "out_priv": str(kp(im, a, "priv")), "out_pub": str(kp(im, a, "pub"))},
                {"id": f"sign|{a}", "op": "sign", "alg": a, "priv": str(kp(im, a, "priv")), "payload": str(payload_path),
                 "out": str(p("tok", "self", im, f"{a}.cbor"))},
                {"id": f"t0-import|{a}", "op": "import_pub", "alg": a, "key": str(p("rfc", f"{a}.pub.cbor"))},
                {"id": f"t0-verify|{a}", "op": "verify", "alg": a, "pub": str(p("rfc", f"{a}.pub.cbor")),
                 "token": str(p("rfc", f"{a}.sign1.cbor"))},
                {"id": f"t0-sign|{a}", "op": "sign", "alg": a, "priv": str(p("rfc", f"{a}.priv.cbor")),
                 "payload": str(payload_path), "out": str(p("tok", "rfckey", im, f"{a}.cbor"))},
            ]
        p1[im] = run_batch(im, jobs, out, "t4p1")

    print("T4 phase 2: cross import, verify, private-key reuse")
    p2 = {}
    for v in impls:
        jobs = []
        for s in impls:
            for a in ALGS:
                jobs += [
                    {"id": f"import|{s}|{a}", "op": "import_pub", "alg": a, "key": str(kp(s, a, "pub"))},
                    {"id": f"verify|{s}|{a}", "op": "verify", "alg": a, "pub": str(kp(s, a, "pub")),
                     "token": str(p("tok", "self", s, f"{a}.cbor"))},
                    {"id": f"xsign|{s}|{a}", "op": "sign", "alg": a, "priv": str(kp(s, a, "priv")),
                     "payload": str(payload_path), "out": str(p("tok", "xpriv", s, v, f"{a}.cbor"))},
                    {"id": f"rfcverify|{s}|{a}", "op": "verify", "alg": a, "pub": str(p("rfc", f"{a}.pub.cbor")),
                     "token": str(p("tok", "rfckey", s, f"{a}.cbor"))},
                ]
        p2[v] = run_batch(v, jobs, out, "t4p2")

    print("T4 phase 3: owners verify tokens made with their private keys")
    p3 = {}
    for o in impls:
        jobs = [{"id": f"own|{v}|{a}", "op": "verify", "alg": a, "pub": str(kp(o, a, "pub")),
                 "token": str(p("tok", "xpriv", o, v, f"{a}.cbor"))}
                for v in impls for a in ALGS if p2[v][f"xsign|{o}|{a}"]["ok"]]
        p3[o] = run_batch(o, jobs, out, "t4p3") if jobs else {}

    t0, t1, t1p, t2 = [], [], [], []
    for im in impls:
        for a in ALGS:
            r = p1[im]
            t0.append({"impl": im, "alg": a, "import_rfc_pub": r[f"t0-import|{a}"]["ok"],
                       "verify_rfc_sign1": r[f"t0-verify|{a}"]["ok"],
                       "rfc_payload_returned": r[f"t0-verify|{a}"]["value"] == rfc[a],
                       "sign_with_rfc_priv": r[f"t0-sign|{a}"]["ok"],
                       "rfc_priv_messages_verified_by": f"{sum(p2[v][f'rfcverify|{im}|{a}']['ok'] for v in impls)}/{len(impls)}",
                       "errors": " | ".join(f"{k.split('|')[0]}: {r[k]['error']}" for k in
                                            (f"t0-import|{a}", f"t0-verify|{a}", f"t0-sign|{a}") if r[k]["error"])})
    for v in impls:
        for s in impls:
            for a in ALGS:
                r = p2[v]
                t1.append({"importer": v, "key_owner": s, "alg": a, "import_ok": r[f"import|{s}|{a}"]["ok"],
                           "error": r[f"import|{s}|{a}"]["error"] or ""})
                vr = r[f"verify|{s}|{a}"]
                t2.append({"signer": s, "verifier": v, "alg": a, "verify_ok": vr["ok"],
                           "payload_ok": vr["value"] == payload.hex(), "error": vr["error"] or ""})
                own = p3[s].get(f"own|{v}|{a}")
                t1p.append({"key_owner": s, "signer_using_owner_priv": v, "alg": a, "sign_ok": r[f"xsign|{s}|{a}"]["ok"],
                            "owner_verifies": bool(own and own["ok"]),
                            "error": r[f"xsign|{s}|{a}"]["error"] or (own and own["error"]) or ""})
    write_csv(out / "t4_rfc9964.csv", t0)
    write_csv(out / "t4_import.csv", t1)
    write_csv(out / "t4_private_key_reuse.csv", t1p)
    write_csv(out / "t4_verify.csv", t2)

    # formats
    fmt = []
    for im in impls:
        for a in ALGS:
            priv = cbor2.loads(kp(im, a, "priv").read_bytes())
            msg_bytes = p("tok", "self", im, f"{a}.cbor").read_bytes()
            msg = cbor2.loads(msg_bytes)
            tagged = isinstance(msg, cbor2.CBORTag)
            arr = msg.value if tagged else msg
            fmt.append({"impl": im, "alg": a, "priv_key_labels": ",".join(str(k) for k in priv),
                        "priv_key_bytes": len(kp(im, a, "priv").read_bytes()),
                        "pub_key_bytes": len(kp(im, a, "pub").read_bytes()),
                        "seed_bytes": len(priv.get(-2, b"")), "tagged": msg.tag if tagged else "untagged",
                        "protected_hex": arr[0].hex(), "unprotected": json.dumps({str(k): str(x) for k, x in arr[1].items()}),
                        "signature_bytes": len(arr[3]), "message_bytes": len(msg_bytes)})
    write_csv(out / "t4_formats.csv", fmt)

    neg = negatives(out, work, impls)

    t0_ok = sum(all(r[k] is True for k in ("import_rfc_pub", "verify_rfc_sign1", "rfc_payload_returned", "sign_with_rfc_priv"))
                for r in t0)
    md = [f"# T4 COSE results, {run}", "",
          "Implementations: " + "; ".join(f"{k} = {v['lib']}" for k, v in IMPLS.items()), "",
          f"## RFC 9964 Appendix A.2: {t0_ok}/{len(t0)} implementation×alg rows pass every check", "",
          "## Public COSE_Key import (importer rows, key owner columns)", "",
          matrix(t1, "importer", "key_owner", lambda r: r["import_ok"], impls), "",
          "## Private COSE_Key reuse (key owner rows, signer columns; owner verifies)", "",
          matrix(t1p, "key_owner", "signer_using_owner_priv", lambda r: r["sign_ok"] and r["owner_verifies"], impls), "",
          "## COSE_Sign1 verification (signer rows, verifier columns)", "",
          matrix(t2, "signer", "verifier", lambda r: r["verify_ok"] and r["payload_ok"], impls), "",
          neg, ""]
    fails = [r for r in t0 if r["errors"]] + [r for r in t1 + t1p + t2 if r.get("error")]
    md += ["## Failures (interop part)", ""] + (sorted({f"- {r.get('impl') or r.get('importer') or r.get('verifier') or r.get('signer_using_owner_priv')}: "
                                                         f"{(r.get('errors') or r.get('error'))[:160]}" for r in fails}) or ["None."])
    (out / "t4_summary.md").write_text("\n".join(md) + "\n")
    print((out / "t4_summary.md").read_text())


def negatives(out, work, impls):
    """COSE-specific negative cases for ML-DSA-65. Returns a markdown section."""
    A = "ML-DSA-65"
    seed = hashlib.sha256(b"mldsa-jose-cose-interop/t4/main").digest()
    sk = KEYCLS[A].from_seed_bytes(seed)
    pub = sk.public_key().public_bytes_raw()
    sk44 = KEYCLS["ML-DSA-44"].from_seed_bytes(hashlib.sha256(b"mldsa-jose-cose-interop/t4/other").digest())
    pub44 = sk44.public_key().public_bytes_raw()
    payload = cbor2.dumps(CLAIMS)
    d = work / "neg"
    d.mkdir(exist_ok=True)
    (d / "main.pub.cbor").write_bytes(cbor2.dumps({1: 7, 3: -49, -1: pub}))

    def sign1(protected_map, unprotected=None, key=sk, ctx=None, aad=b"", tag=18, body=payload, protected_raw=None):
        prot = protected_raw if protected_raw is not None else (cbor2.dumps(protected_map) if protected_map else b"")
        tbs = cbor2.dumps(["Signature1", prot, aad, body])
        sig = key.sign(tbs, ctx)
        arr = [prot, unprotected or {}, body, sig]
        return arr, (cbor2.dumps(cbor2.CBORTag(tag, arr)) if tag else cbor2.dumps(arr))

    cases = []

    def msg_case(cid, desc, data, expected="reject", ref="", pub_file="main.pub.cbor"):
        (d / f"{cid}.cbor").write_bytes(data)
        cases.append({"case": cid, "desc": desc, "expected": expected, "ref": ref,
                      "job": {"op": "verify", "alg": A, "pub": str(d / pub_file), "token": str(d / f"{cid}.cbor")}})

    arr, good = sign1({1: -49})
    msg_case("D0", "valid tagged COSE_Sign1 (control)", good, "accept")
    _, untagged = sign1({1: -49}, tag=None)
    msg_case("D1", "valid untagged COSE_Sign1", untagged, "either", "RFC 9052 §2 (tag use is application-defined)")
    _, m = sign1({1: -48}, key=sk44)
    msg_case("M01", "protected alg -48 (ML-DSA-44, own valid signature); verifier allows only -49", m, ref="RFC 9052 §8")
    _, m = sign1({}, unprotected={1: -49})
    msg_case("M02", "alg only in the unprotected header (empty protected header)", m, "either",
             "RFC 9052 §3.1 (alg MUST be authenticated where changing it is an attack vector)")
    bad = bytearray(arr[3]); bad[len(bad) // 2] ^= 1
    msg_case("M03", "one bit flipped in the signature", cbor2.dumps(cbor2.CBORTag(18, [arr[0], {}, arr[2], bytes(bad)])))
    msg_case("M04", "signature truncated by one byte", cbor2.dumps(cbor2.CBORTag(18, [arr[0], {}, arr[2], arr[3][:-1]])))
    changed = cbor2.dumps({**CLAIMS, 2: "svc-admin"})
    msg_case("M05", "payload changed after signing", cbor2.dumps(cbor2.CBORTag(18, [arr[0], {}, changed, arr[3]])))
    _, m = sign1({1: -49, 2: [-65537], -65537: True})
    msg_case("M06", "crit lists an unknown private-use protected header label (-65537)", m,
             ref="RFC 9052 §3.1 (MUST reject)")
    _, m = sign1({1: -49}, ctx=b"cose")
    msg_case("M07", "signed with non-empty ML-DSA context string \"cose\"", m, ref="RFC 9964 §5")
    _, m = sign1({1: -49}, aad=b"other-aad")
    msg_case("M08", "signed with external AAD \"other-aad\"; verifier uses empty AAD", m, ref="RFC 9052 §4.4")
    _, m = sign1({1: -49}, tag=17)
    msg_case("M09", "valid COSE_Sign1 under CBOR tag 17 (COSE_Mac0)", m, ref="RFC 9052 §2")
    _, m = sign1(None, protected_raw=bytes.fromhex("a2013830" "0130"))  # {1:-49, 1:-17} duplicate label
    msg_case("M10", "protected header with duplicate label 1 (-49 then -17)", m, ref="RFC 8949 §5.6 / RFC 9052 §3 (no duplicates)")
    _, m = sign1({1: -49, 2: [99], 99: True})
    msg_case("M11", "crit lists an unassigned protected header label (99)", m, ref="RFC 9052 §3.1 (MUST reject)")

    def key_case(cid, desc, op, key_map, expected="reject", ref="", token="D0"):
        (d / f"{cid}.key.cbor").write_bytes(cbor2.dumps(key_map))
        job = {"op": op, "alg": A}
        if op == "import_pub":
            job["key"] = str(d / f"{cid}.key.cbor")
        elif op == "verify":
            job.update({"pub": str(d / f"{cid}.key.cbor"), "token": str(d / f"{token}.cbor")})
        else:
            job.update({"priv": str(d / f"{cid}.key.cbor"), "payload": str(d / "payload.cbor"),
                        "out": str(d / f"{cid}.signed.{{impl}}.cbor")})
        cases.append({"case": cid, "desc": desc, "expected": expected, "ref": ref, "job": job})

    (d / "payload.cbor").write_bytes(payload)
    key_case("CK01", "OKP-style key (kty 1, crv label -1 = alg, x = public key)", "import_pub",
             {1: 1, 3: -49, -1: -49, -2: pub}, ref="RFC 9964 §3 (kty AKP = 7)")
    key_case("CK02", "AKP COSE_Key without alg", "import_pub", {1: 7, -1: pub}, ref="RFC 9964 §3 (alg REQUIRED)")
    key_case("CK03", "verify D0 with alg -49 key holding an ML-DSA-44 public key", "verify",
             {1: 7, 3: -49, -1: pub44}, ref="RFC 9964 §7.3")
    key_case("CK04", "public key given as a text string instead of a byte string", "import_pub",
             {1: 7, 3: -49, -1: pub.hex()}, ref="RFC 9964 §3 (bstr)")
    node = ROOT / "node/node_modules/.bin/node"
    exp = json.loads(subprocess.run([str(node), str(ROOT / "node/expand_seed.mjs"), A, seed.hex()],
                                    capture_output=True, text=True, check=True, cwd=ROOT / "node").stdout)
    key_case("CK05", "priv holds the 4032-byte expanded private key", "sign",
             {1: 7, 3: -49, -1: pub, -2: bytes.fromhex(exp["expanded"])}, ref="RFC 9964 §4, §7.3")
    other_pub = KEYCLS[A].from_seed_bytes(hashlib.sha256(b"x").digest()).public_key().public_bytes_raw()
    key_case("CK06", "priv seed and pub from different key pairs", "sign", {1: 7, 3: -49, -1: other_pub, -2: seed},
             "either", "RFC 9964 §7.4")

    raw = {}
    for im in impls:
        jobs = [{"id": c["case"], **{k: (v.replace("{impl}", im) if isinstance(v, str) else v) for k, v in c["job"].items()}}
                for c in cases]
        raw[im] = run_batch(im, jobs, out, "t4neg")

    def ck06_note(im):
        f = d / f"CK06.signed.{im}.cbor"
        if not f.exists():
            return ""
        m = cbor2.loads(f.read_bytes())
        arr = m.value if isinstance(m, cbor2.CBORTag) else m
        tbs = cbor2.dumps(["Signature1", arr[0], b"", arr[2]])
        under = []
        for name, pk in (("seed-derived key", pub), ("COSE_Key pub", other_pub)):
            try:
                PUBCLS[A].from_public_bytes(pk).verify(arr[3], tbs)
                under.append(name)
            except Exception:
                pass
        return "signature verifies under " + (" and ".join(under) or "neither key")

    rows = []
    for c in cases:
        for im in impls:
            r = raw[im][c["case"]]
            outcome = "accept" if r["ok"] else "reject"
            rows.append({"case": c["case"], "impl": im, "expected": c["expected"], "outcome": outcome,
                         "conforms": c["expected"] == "either" or outcome == c["expected"],
                         "error": (r["error"] or "")[:300],
                         "note": ck06_note(im) if c["case"] == "CK06" and r["ok"] else "",
                         "desc": c["desc"], "ref": c["ref"]})
    write_csv(out / "t4_negative.csv", rows)
    lines = ["## COSE negative cases (ML-DSA-65)", "",
             "A = accepted, R = rejected, **!** = differs from the expected outcome.", "",
             "| case | expected | " + " | ".join(impls) + " | description |", "|---|---|" + "---|" * len(impls) + "---|"]
    for c in cases:
        cells = []
        for im in impls:
            r = next(x for x in rows if x["case"] == c["case"] and x["impl"] == im)
            m = "A" if r["outcome"] == "accept" else "R"
            cells.append(m if r["conforms"] else f"**{m}!**")
        lines.append(f"| {c['case']} | {c['expected']} | " + " | ".join(cells) + f" | {c['desc']} |")
    dev = [r for r in rows if not r["conforms"]]
    lines += ["", f"Deviations: {len(dev)}", ""] + [f"- {r['case']} / {r['impl']}: {r['outcome']} – {r['desc']}" for r in dev]
    notes = [r for r in rows if r["note"]]
    lines += [f"- {r['case']} / {r['impl']}: {r['note']}" for r in notes]
    return "\n".join(lines)


if __name__ == "__main__":
    main()
