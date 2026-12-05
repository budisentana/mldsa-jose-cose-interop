"""Harness CLI for Python jwcrypto (see docs/cli-protocol.md)."""
import json
import sys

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
    raise ValueError(f"unknown op {op}")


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
