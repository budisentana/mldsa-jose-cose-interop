"""Harness CLI for Python jwcrypto (see docs/cli-protocol.md)."""
import json
import sys
import time

from jwcrypto import jwk, jws


def load_jwk(path):
    with open(path, encoding="utf-8") as f:
        return jwk.JWK(**json.load(f))


def write(path, data):
    with open(path, "w", encoding="utf-8") as f:
        f.write(data)


def run(job):
    op = job["op"]
    if op == "keygen":
        key = jwk.JWK.generate(kty="AKP", alg=job["alg"])
        write(job["out_priv"], key.export(private_key=True))
        write(job["out_pub"], key.export_public())
        return None
    if op == "sign":
        key = load_jwk(job["priv"])
        with open(job["payload"], "rb") as f:
            payload = f.read()
        obj = jws.JWS(payload)
        obj.allowed_algs = [job["alg"]]
        obj.add_signature(key, alg=job["alg"],
                          protected=json.dumps({"alg": job["alg"], "typ": "JWT"},
                                                    separators=(",", ":")))
        write(job["out"], obj.serialize(compact=True))
        return None
    if op == "verify":
        key = load_jwk(job["pub"])
        with open(job["token"], encoding="utf-8") as f:
            token = f.read().strip()
        obj = jws.JWS()
        obj.allowed_algs = [job["alg"]]
        obj.deserialize(token)
        obj.verify(key, alg=job["alg"])
        return obj.payload.decode("utf-8")
    if op == "import_pub":
        key = load_jwk(job["jwk"])
        if key.has_private:
            raise ValueError("public JWK parsed as private key")
        return None
    if op == "thumbprint":
        return load_jwk(job["jwk"]).thumbprint()
    if op == "bench":
        return json.dumps(bench(job))
    raise ValueError(f"unknown op {op}")


def bench(job):
    """Time sign and verify in-process; keys are parsed once, outside the timed loop."""
    alg = job["alg"]
    sk, pk = load_jwk(job["priv"]), load_jwk(job["pub"])
    with open(job["payload"], "rb") as f:
        payload = f.read()
    header = json.dumps({"alg": alg, "typ": "JWT"}, separators=(",", ":"))

    def sign():
        obj = jws.JWS(payload)
        obj.allowed_algs = [alg]
        obj.add_signature(sk, alg=alg, protected=header)
        return obj.serialize(compact=True)

    def verify(tok):
        obj = jws.JWS()
        obj.allowed_algs = [alg]
        obj.deserialize(tok)
        obj.verify(pk, alg=alg)
        return obj.payload

    tok = sign()
    out = {"sign": [], "verify": []}
    for _ in range(job["warmup"]):
        sign()
        verify(tok)
    for _ in range(job["n"]):
        t = time.perf_counter_ns(); sign(); out["sign"].append(time.perf_counter_ns() - t)
    for _ in range(job["n"]):
        t = time.perf_counter_ns(); verify(tok); out["verify"].append(time.perf_counter_ns() - t)
    return out


def main():
    jobs = json.load(open(sys.argv[1], encoding="utf-8"))["jobs"]
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        for job in jobs:
            try:
                res = {"id": job["id"], "ok": True, "error": None, "value": run(job)}
            except Exception as e:  # record and continue
                res = {"id": job["id"], "ok": False,
                       "error": f"{type(e).__name__}: {e}", "value": None}
            out.write(json.dumps(res) + "\n")


if __name__ == "__main__":
    main()
