"""T3: malformed and adversarial tokens and keys, run against every JOSE implementation.

Usage: python/.venv/bin/python driver/run_t3.py RUN_NAME
(needs pyca/cryptography >= 51 for ML-DSA, hence the project venv). Build the CLIs first
with scripts/build.sh. Results go to results/RUN_NAME/t3_*.

All artifacts are made here, independently of the libraries under test: ML-DSA signatures
with pyca/cryptography, expanded private keys with @noble/post-quantum. Keys come from fixed
seeds so every artifact can be regenerated.
"""
import base64
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_t0_t2 import IMPLS, ROOT, run_batch, write_csv  # noqa: E402

KEYCLS = {"ML-DSA-44": mldsa.MLDSA44PrivateKey, "ML-DSA-65": mldsa.MLDSA65PrivateKey,
          "ML-DSA-87": mldsa.MLDSA87PrivateKey}
PUBCLS = {"ML-DSA-44": mldsa.MLDSA44PublicKey, "ML-DSA-65": mldsa.MLDSA65PublicKey,
          "ML-DSA-87": mldsa.MLDSA87PublicKey}
A = "ML-DSA-65"          # parameter set under test
OTHER = "ML-DSA-44"      # "wrong" parameter set
CLAIMS = {"iss": "interop-driver", "sub": "svc-a", "aud": "svc-b",
          "iat": 1764892800, "exp": 4102444800, "jti": "t3"}


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def seed_for(label):
    return hashlib.sha256(f"mldsa-jose-cose-interop/t3/{label}".encode()).digest()


def key(alg, label):
    sk = KEYCLS[alg].from_seed_bytes(seed_for(label))
    return sk, sk.public_key().public_bytes_raw()


def jwk(alg, pub, seed=None, **extra):
    j = {"kty": "AKP", "alg": alg, "pub": b64e(pub)}
    if seed is not None:
        j["priv"] = b64e(seed)
    j.update(extra)
    return j


def header_b64(h):
    return b64e(h.encode() if isinstance(h, str) else json.dumps(h, separators=(",", ":")).encode())


def jws(header, payload, signer, ctx=None):
    """Compact JWS; header may be a dict or a raw JSON string (for duplicate members)."""
    h = header_b64(header)
    p = b64e(payload)
    sig = signer.sign(f"{h}.{p}".encode(), ctx) if signer is not None else b""
    return f"{h}.{p}.{b64e(sig)}", sig


def main():
    run = sys.argv[1] if len(sys.argv) > 1 else time.strftime("run-%Y%m%d-%H%M")
    out = ROOT / "results" / run
    art = out / "t3-artifacts"
    for d in ("jobs", "raw", "t3-artifacts"):
        (out / d).mkdir(parents=True, exist_ok=True)

    payload = json.dumps(CLAIMS, separators=(",", ":")).encode()
    sk, pub = key(A, "main")
    sk44, pub44 = key(OTHER, "other")
    sk_att, pub_att = key(A, "attacker")
    std = {"alg": A, "typ": "JWT"}

    files = {}

    def put(name, data):
        p = art / name
        p.write_text(data if isinstance(data, str) else json.dumps(data))
        files[name] = str(p)
        return str(p)

    put("main.pub.json", jwk(A, pub))
    put("other.pub.json", jwk(OTHER, pub44))

    cases = []  # (id, group, description, op, expected, job-fields)

    def tok_case(cid, desc, token, expected="reject", pub_file="main.pub.json", alg=A, ref=""):
        put(f"{cid}.jws", token)
        cases.append({"case": cid, "group": "token", "desc": desc, "expected": expected, "ref": ref,
                      "job": {"op": "verify", "alg": alg, "pub": files[pub_file], "token": files[f"{cid}.jws"]}})

    good, sig = jws(std, payload, sk)
    tok_case("C0", "valid ML-DSA-65 token (control)", good, "accept")

    t, _ = jws({"alg": OTHER, "typ": "JWT"}, payload, sk44)
    tok_case("N01", "token is ML-DSA-44 (own valid signature); verifier allows only ML-DSA-65 with a 65 key", t,
             ref="RFC 7515 §10.7")
    t, _ = jws(std, payload, sk44)
    tok_case("N02", "header says ML-DSA-65 but signed with an ML-DSA-44 key; verifier given that 44 key "
                    "(JWK alg ML-DSA-44) and allows ML-DSA-65", t, pub_file="other.pub.json",
             ref="RFC 9964 §3 (alg REQUIRED on AKP keys)")
    tok_case("N03", "alg \"none\", empty signature", f"{header_b64({'alg': 'none', 'typ': 'JWT'})}.{b64e(payload)}.",
             ref="RFC 7515 §10.7")
    ec_key = ec.generate_private_key(ec.SECP256R1())
    h = header_b64({"alg": "ES256", "typ": "JWT"})
    r_, s_ = decode_dss_signature(ec_key.sign(f"{h}.{b64e(payload)}".encode(), ec.ECDSA(hashes.SHA256())))
    tok_case("N04", "ES256 token signed by an EC P-256 key", f"{h}.{b64e(payload)}.{b64e(r_.to_bytes(32, 'big') + s_.to_bytes(32, 'big'))}",
             ref="RFC 7515 §10.7")
    t, _ = jws({"alg": "ES256", "typ": "JWT"}, payload, sk)
    tok_case("N05", "header says ES256 but the signature is ML-DSA-65 by the right key", t, ref="RFC 7515 §10.7")
    h, p, s = good.split(".")
    flipped = bytearray(sig)
    flipped[len(flipped) // 2] ^= 0x01
    tok_case("N06", "one bit flipped in the middle of the signature", f"{h}.{p}.{b64e(bytes(flipped))}")
    tok_case("N07", "signature truncated by one byte", f"{h}.{p}.{b64e(sig[:-1])}")
    tok_case("N08", "one zero byte appended to the signature", f"{h}.{p}.{b64e(sig + b'\x00')}")
    tampered = json.dumps({**CLAIMS, "sub": "svc-admin"}, separators=(",", ":")).encode()
    tok_case("N09", "payload changed after signing (sub: svc-a -> svc-admin)", f"{h}.{b64e(tampered)}.{s}")
    t, _ = jws(std, payload, sk, ctx=b"jose")
    tok_case("N10", "signed with non-empty ML-DSA context string \"jose\"", t, ref="RFC 9964 §5 (ctx MUST be empty)")
    dup_last_ok = '{"alg":"' + OTHER + '","typ":"JWT","alg":"' + A + '"}'
    t, _ = jws(dup_last_ok, payload, sk)
    tok_case("N11", "duplicate alg members, last one is ML-DSA-65 (correct)", t, "either",
             ref="RFC 7515 §4: reject, or use the last member")
    dup_first_ok = '{"alg":"' + A + '","typ":"JWT","alg":"' + OTHER + '"}'
    t, _ = jws(dup_first_ok, payload, sk)
    tok_case("N12", "duplicate alg members, first one is ML-DSA-65, last one is ML-DSA-44", t,
             ref="RFC 7515 §4: accepting means the parser kept the first member")
    t, _ = jws({"alg": A, "typ": "JWT", "crit": ["x-must-understand"], "x-must-understand": True}, payload, sk)
    tok_case("N13", "crit lists an unknown header parameter", t, ref="RFC 7515 §4.1.11 (MUST reject)")
    std64 = base64.b64encode(sig).decode().rstrip("=")
    tok_case("N14", "signature encoded with standard base64 (+ and /) instead of base64url",
             f"{h}.{p}.{std64}" if ("+" in std64 or "/" in std64) else "UNUSABLE", ref="RFC 7515 §2")
    att_jwk = jwk(A, pub_att)
    t, _ = jws({"alg": A, "typ": "JWT", "jwk": att_jwk}, payload, sk_att)
    tok_case("N15", "signed by an attacker key that is embedded in the header (\"jwk\"); verifier has the real key", t,
             ref="RFC 7515 §4.1.3, §10")
    t, _ = jws(std, b"", sk)
    tok_case("N16", "empty payload, valid signature", t, "either", ref="valid JWS; JWT layer may reject")
    big = json.dumps({**CLAIMS, "pad": "x" * (1 << 20)}, separators=(",", ":")).encode()
    t, _ = jws(std, big, sk)
    tok_case("N17", "1 MiB payload, valid signature", t, "either", ref="size policy")

    # ---- key cases ----
    def key_case(cid, desc, op, jwk_obj, expected="reject", ref=""):
        path = put(f"{cid}.jwk.json", jwk_obj)
        job = {"op": op, "alg": A}
        if op == "import_pub":
            job["jwk"] = path
        else:
            job.update({"priv": path, "payload": put(f"{cid}.payload", payload.decode()),
                        "out": str(art / f"{cid}.signed.{{impl}}.jws")})
        cases.append({"case": cid, "group": "key", "desc": desc, "expected": expected, "ref": ref, "job": job})

    key_case("K01", "pre-RFC key type kty \"ML-DSA\" (drafts -02/-03)", "import_pub",
             {"kty": "ML-DSA", "alg": A, "pub": b64e(pub)}, ref="RFC 9964 §3 (kty AKP)")
    key_case("K02", "AKP public key without alg", "import_pub", {"kty": "AKP", "pub": b64e(pub)},
             ref="RFC 9964 §3 (alg REQUIRED)")
    key_case("K03", "AKP public key one byte short", "import_pub", jwk(A, pub[:-1]), "either",
             ref="RFC 9964 §7.3: validation may wait until use, see K03v")
    key_case("K04", "alg ML-DSA-65 with an ML-DSA-44-sized public key", "import_pub", jwk(A, pub44), "either",
             ref="RFC 9964 §7.3: validation may wait until use, see K04v")
    key_case("K05", "OKP-style key (kty OKP, crv ML-DSA-65, x = public key)", "import_pub",
             {"kty": "OKP", "crv": A, "alg": A, "x": b64e(pub)}, "either",
             ref="RFC 9964 §3 (kty AKP); see K05v")

    def use_case(cid, desc, key_file, token_case, expected="reject", ref=""):
        cases.append({"case": cid, "group": "key-use", "desc": desc, "expected": expected, "ref": ref,
                      "job": {"op": "verify", "alg": A, "pub": files[key_file], "token": files[f"{token_case}.jws"]}})

    use_case("K03v", "verify the valid C0 token with the one-byte-short public key (K03)", "K03.jwk.json", "C0",
             ref="RFC 9964 §7.3 (validate before use)")
    use_case("K04v", "verify the N02 token (header ML-DSA-65, ML-DSA-44 signature) with the K04 key "
                     "(alg ML-DSA-65, ML-DSA-44 public key)", "K04.jwk.json", "N02", ref="RFC 9964 §7.3")
    use_case("K05v", "verify the valid C0 token with the OKP-style key (K05)", "K05.jwk.json", "C0",
             ref="RFC 9964 §3")
    key_case("K06", "valid AKP public key with extra unknown members", "import_pub",
             jwk(A, pub, **{"ext": True, "x-vendor": "abc"}), "accept", ref="RFC 7517 §4 (ignore unknown)")
    node = ROOT / "node/node_modules/.bin/node"
    exp = json.loads(subprocess.run([str(node), str(ROOT / "node/expand_seed.mjs"), A, seed_for("main").hex()],
                                    capture_output=True, text=True, check=True, cwd=ROOT / "node").stdout)
    if bytes.fromhex(exp["pub"]) != pub:
        sys.exit("noble and pyca derive different public keys from the same seed")
    key_case("K07", "priv holds the 4032-byte expanded private key instead of the 32-byte seed", "sign",
             jwk(A, pub, bytes.fromhex(exp["expanded"])), ref="RFC 9964 §4, §7.3 (seed length check MUST)")
    key_case("K08", "priv is a 31-byte seed", "sign", jwk(A, pub, seed_for("main")[:31]), ref="RFC 9964 §7.3")
    key_case("K09", "priv seed and pub belong to different key pairs", "sign",
             jwk(A, pub_att, seed_for("main")), "either", ref="RFC 9964 §7.4 (no required behaviour)")
    key_case("K10", "private key in a draft-06 \"seed\" member, no priv", "sign",
             {"kty": "AKP", "alg": A, "pub": b64e(pub), "seed": b64e(seed_for("main"))}, ref="RFC 9964 §3, §4")

    # ---- run ----
    impls = list(IMPLS)
    raw = {}
    for im in impls:
        jobs = []
        for c in cases:
            if c["job"].get("token") and Path(c["job"]["token"]).read_text() == "UNUSABLE":
                continue
            j = {k: (v.replace("{impl}", im) if isinstance(v, str) else v) for k, v in c["job"].items()}
            jobs.append({"id": c["case"], **j})
        raw[im] = run_batch(im, jobs, out, "t3")

    # K09: which public key does the produced signature verify under?
    def k09_note(im):
        p = art / f"K09.signed.{im}.jws"
        if not p.exists():
            return ""
        h, pl, s = p.read_text().strip().split(".")
        msg, sg = f"{h}.{pl}".encode(), base64.urlsafe_b64decode(s + "==")
        under = []
        for name, pk in (("seed-derived key", pub), ("JWK pub", pub_att)):
            try:
                PUBCLS[A].from_public_bytes(pk).verify(sg, msg)
                under.append(name)
            except Exception:
                pass
        return "signature verifies under " + (" and ".join(under) or "neither key")

    rows = []
    for c in cases:
        for im in impls:
            r = raw[im].get(c["case"])
            if r is None:
                outcome, err, note = "n/a", "", "artifact not applicable"
            else:
                outcome = "accept" if r["ok"] else "reject"
                err = r["error"] or ""
                note = k09_note(im) if c["case"] == "K09" and r["ok"] else (r["value"] or "" if c["group"] == "key" else "")
                if c["group"] == "key-use" and r["ok"]:
                    note = "returned payload: " + (r["value"] or "")[:80]
            conforms = (c["expected"] == "either" or outcome == c["expected"]) if outcome != "n/a" else ""
            rows.append({"case": c["case"], "group": c["group"], "impl": im, "expected": c["expected"],
                         "outcome": outcome, "conforms": conforms, "error_class": classify(err),
                         "error": err[:300], "note": note[:200], "desc": c["desc"], "ref": c["ref"]})
    write_csv(out / "t3_negative.csv", rows)

    # summary table: case rows, implementation columns
    lines = ["| case | expected | " + " | ".join(impls) + " | description |",
             "|---|---|" + "---|" * len(impls) + "---|"]
    for c in cases:
        cells = []
        for im in impls:
            r = next(x for x in rows if x["case"] == c["case"] and x["impl"] == im)
            mark = {"accept": "A", "reject": "R", "n/a": "–"}[r["outcome"]]
            if r["conforms"] is False:
                mark = f"**{mark}!**"
            cells.append(mark)
        lines.append(f"| {c['case']} | {c['expected']} | " + " | ".join(cells) + f" | {c['desc']} |")
    deviations = [r for r in rows if r["conforms"] is False]
    md = [f"# T3 negative cases, {run}", "",
          f"Parameter set {A}. A = accepted, R = rejected, **!** = differs from the expected outcome.", "",
          "\n".join(lines), "", f"## Deviations ({len(deviations)})", ""]
    md += [f"- {r['case']} / {r['impl']}: {r['outcome']} – {r['desc']} ({r['note'] or r['error'][:120]})"
           for r in deviations] or ["None."]
    cls = {}
    for r in rows:
        if r["outcome"] == "reject":
            cls.setdefault(r["impl"], {}).setdefault(r["error_class"], 0)
            cls[r["impl"]][r["error_class"]] += 1
    md += ["", "## Error classes of rejections", "", "| impl | " + " | ".join(ERROR_CLASSES) + " |",
           "|---|" + "---|" * len(ERROR_CLASSES)]
    for im in impls:
        md.append(f"| {im} | " + " | ".join(str(cls.get(im, {}).get(k, 0)) for k in ERROR_CLASSES) + " |")
    (out / "t3_summary.md").write_text("\n".join(md) + "\n")
    print((out / "t3_summary.md").read_text())


ERROR_CLASSES = ["algorithm", "header", "key", "signature", "format", "size", "runtime"]

# Generic wrapper text that some libraries put around the root cause; removed before classifying.
_WRAPPERS = [
    r"could not verify message using any of the signatures or keys",
    r"failed to verify signature #\d+ with key \*jwk\.\w+",
    r"signature #\d+ could not be verified with any of the keys",
    r"Verification failed for all signatures",
]
# First match wins.
_RULES = [
    ("runtime", r"NoneType|has no len|panic|NullPointer|AttributeError"),
    ("header", r"crit|duplicate|Invalid JWS header|invalid protected header|invalid type: map|Extension Header"),
    ("key", r"jwk\.|JWK|ParseKey|keyData|kty|seed|AKP|public key|key pair|invalid ML-DSA|'encoding'|"
            r"\bpriv\b|\bpub\b|CryptoKey|key type|key alg|parameter set mism"),
    ("algorithm", r'"alg"|alg mismatch|alg not accepted|algorithm|unsupported alg|\bnone\b|ES256'),
    ("size", r"too long|too large"),
    ("signature", r"signature|verif|tag didn't|cryptographic primitive"),
    ("format", r"base64|encoding|decode|parse|json|EOF|expected value|invalid input|format"),
]


def classify(err):
    if not err:
        return ""
    for w in _WRAPPERS:
        err = re.sub(w, "", err, flags=re.I)
    for name, pat in _RULES:
        if re.search(pat, err, re.I):
            return name
    return "unclassified"


if __name__ == "__main__":
    main()
