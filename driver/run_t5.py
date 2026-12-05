"""T5 (secondary): sign and verify latency of the six JOSE implementations on identical
keys and payload.

Usage: python/.venv/bin/python driver/run_t5.py RUN_NAME [N] [WARMUP] [REPS]
All timing samples (ns) are written to results/RUN_NAME/t5_samples.json.gz, keyed
"impl|alg|op", one list per repetition.
Defaults: N=1000 timed operations per op, WARMUP=1000, REPS=3. Each repetition starts a fresh
process per implementation, one implementation at a time, with the implementation order
rotated between repetitions. Timing is in-process with each language's monotonic clock;
keys are parsed once, outside the timed loop.

Limitation: a 2-vCPU KVM cloud VM with no control over CPU frequency or co-tenants. The
numbers compare libraries on the same machine; they are not absolute ML-DSA costs.
"""
import base64
import gzip
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run_t0_t2 import IMPLS, ROOT, write_csv  # noqa: E402
from run_t3 import KEYCLS  # noqa: E402

ALGS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
CLAIMS = {"iss": "interop-driver", "sub": "svc-a", "aud": "svc-b",
          "iat": 1764892800, "exp": 4102444800, "jti": "t5"}


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def pct(xs, q):
    xs = sorted(xs)
    k = (len(xs) - 1) * q
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def cpu_model():
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor()


def main():
    run = sys.argv[1] if len(sys.argv) > 1 else time.strftime("run-%Y%m%d-%H%M")
    n = int(sys.argv[2]) if len(sys.argv) > 2 else 1000
    warmup = int(sys.argv[3]) if len(sys.argv) > 3 else 1000
    reps = int(sys.argv[4]) if len(sys.argv) > 4 else 3
    out = ROOT / "results" / run
    work = out / "t5-artifacts"
    for d in ("jobs", "raw", "t5-artifacts"):
        (out / d).mkdir(parents=True, exist_ok=True)

    payload = work / "claims.json"
    payload.write_bytes(json.dumps(CLAIMS, separators=(",", ":")).encode())
    keys = {}
    for alg in ALGS:
        seed = hashlib.sha256(f"mldsa-jose-cose-interop/t5/{alg}".encode()).digest()
        pub = KEYCLS[alg].from_seed_bytes(seed).public_key().public_bytes_raw()
        pj = {"kty": "AKP", "alg": alg, "pub": b64e(pub)}
        (work / f"{alg}.pub.json").write_text(json.dumps(pj))
        (work / f"{alg}.priv.json").write_text(json.dumps({**pj, "priv": b64e(seed)}))
        keys[alg] = (work / f"{alg}.priv.json", work / f"{alg}.pub.json")

    # Benchmark entries: label -> (implementation, extra job fields). go-jwx is timed twice:
    # signing with its jwk.Key (as in T0-T4) and with a raw *mldsa.PrivateKey exported once.
    entries = {im: (im, {}) for im in IMPLS}
    entries = {**{k: v for k, v in entries.items() if k == "go-jwx"},
               "go-jwx-rawkey": ("go-jwx", {"raw_key": True}),
               **{k: v for k, v in entries.items() if k != "go-jwx"}}
    impls = list(entries)
    samples = {}  # (impl, alg, op) -> list of per-rep sample lists
    for rep in range(reps):
        order = impls[rep % len(impls):] + impls[:rep % len(impls)]
        print(f"rep {rep + 1}/{reps}: " + ", ".join(order))
        for im in order:
            base, extra = entries[im]
            jobs = [{"id": f"bench|{alg}", "op": "bench", "alg": alg, "priv": str(keys[alg][0]),
                     "pub": str(keys[alg][1]), "payload": str(payload), "warmup": warmup, "n": n, **extra}
                    for alg in ALGS]
            jp, rp = out / "jobs" / f"t5-r{rep + 1}-{im}.json", out / "raw" / f"t5-r{rep + 1}-{im}.jsonl"
            jp.write_text(json.dumps({"jobs": jobs}))
            t = time.time()
            p = subprocess.run(IMPLS[base]["cmd"]() + [str(jp), str(rp)], capture_output=True, text=True)
            if p.returncode != 0:
                sys.exit(f"{im}: exit {p.returncode}\n{p.stderr[-1500:]}")
            for line in rp.read_text().splitlines():
                r = json.loads(line)
                if not r["ok"]:
                    sys.exit(f"{im} {r['id']}: {r['error']}")
                alg = r["id"].split("|")[1]
                v = json.loads(r["value"])
                for op in ("sign", "verify"):
                    samples.setdefault((im, alg, op), []).append(v[op])
            print(f"  {im:13s} {time.time() - t:6.1f}s")
            rp.unlink()  # samples are kept in t5_samples.json.gz instead

    with gzip.open(out / "t5_samples.json.gz", "wt", encoding="utf-8") as f:
        json.dump({f"{im}|{alg}|{op}": per_rep for (im, alg, op), per_rep in samples.items()}, f)

    rows = []
    for (im, alg, op), per_rep in samples.items():
        pooled = [x for r in per_rep for x in r]
        meds = [statistics.median(r) for r in per_rep]
        med = statistics.median(meds)
        base = entries[im][0]
        rows.append({"impl": im, "lang": IMPLS[base]["lang"], "kind": IMPLS[base]["kind"], "alg": alg, "op": op,
                     "median_us": round(med / 1000, 1),
                     "p95_us": round(pct(pooled, 0.95) / 1000, 1),
                     "p99_us": round(pct(pooled, 0.99) / 1000, 1),
                     "rep_median_spread_pct": round((max(meds) - min(meds)) / med * 100, 1),
                     "ops_per_s": round(1e9 / med),
                     "reps": len(per_rep), "n_per_rep": len(per_rep[0])})
    for alg in ALGS:
        for op in ("sign", "verify"):
            sel = [r for r in rows if r["alg"] == alg and r["op"] == op]
            best = min(r["median_us"] for r in sel)
            for r in sel:
                r["x_fastest"] = round(r["median_us"] / best, 2)
    rows.sort(key=lambda r: (r["op"], r["alg"], r["median_us"]))
    write_csv(out / "t5_speed.csv", rows)

    env = {"cpu_model": cpu_model(), "cpus": os.cpu_count(), "machine": platform.platform(),
           "loadavg_before": open("/proc/loadavg").read().split()[:3] if os.path.exists("/proc/loadavg") else None,
           "n": n, "warmup": warmup, "reps": reps,
           "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    (out / "t5_env.json").write_text(json.dumps(env, indent=2))

    md = [f"# T5 sign/verify latency (secondary), {run}", "",
          f"{env['cpu_model']}, {env['cpus']} vCPU (KVM). N={n} timed operations per op after {warmup} "
          f"warm-up operations, {reps} repetitions in fresh processes. Median of the per-repetition medians; "
          "p95 over all samples; spread = (max − min) / median of the repetition medians.", "",
          "**Limitation:** shared 2-vCPU cloud VM without CPU-frequency control; values compare libraries "
          "on one machine and are not absolute ML-DSA costs. Rust jwt-simple times its JWT API (claims "
          "creation and validation included); the others time JWS sign/verify.", ""]
    for op in ("sign", "verify"):
        md += [f"## {op} (µs)", "", "| impl | " + " | ".join(f"{a} median (p95)" for a in ALGS) + " | × fastest (ML-DSA-65) | spread % (65) |",
               "|---|" + "---|" * (len(ALGS) + 2)]
        for im in impls:
            cells = []
            for a in ALGS:
                r = next(x for x in rows if x["impl"] == im and x["alg"] == a and x["op"] == op)
                cells.append(f"{r['median_us']} ({r['p95_us']})")
            r65 = next(x for x in rows if x["impl"] == im and x["alg"] == "ML-DSA-65" and x["op"] == op)
            md.append(f"| {im} | " + " | ".join(cells) + f" | {r65['x_fastest']} | {r65['rep_median_spread_pct']} |")
        md.append("")
    (out / "t5_summary.md").write_text("\n".join(md) + "\n")
    print((out / "t5_summary.md").read_text())


if __name__ == "__main__":
    main()
