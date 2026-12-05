"""COSE harness CLI, Python reference implementation (see docs/cli-protocol.md).

pycose 1.1.0 and python-cwt 4.0.0 cannot represent AKP keys (kty 7), so this is a small
reference COSE_Sign1 implementation written for the study: CBOR with cbor2, ML-DSA with
pyca/cryptography. It is labelled "reference", not a library, in the results.
"""
import json
import secrets
import sys

import cbor2
from cryptography.hazmat.primitives.asymmetric import mldsa

ALGS = {"ML-DSA-44": -48, "ML-DSA-65": -49, "ML-DSA-87": -50}
PRIV = {-48: mldsa.MLDSA44PrivateKey, -49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}
PUB = {-48: mldsa.MLDSA44PublicKey, -49: mldsa.MLDSA65PublicKey, -50: mldsa.MLDSA87PublicKey}
KTY, ALG, AKP_PUB, AKP_PRIV, KTY_AKP = 1, 3, -1, -2, 7
H_ALG, H_CRIT = 1, 2


def read(path):
    with open(path, "rb") as f:
        return f.read()


def load_key(path, alg, private):
    k = cbor2.loads(read(path))
    if not isinstance(k, dict) or k.get(KTY) != KTY_AKP:
        raise ValueError(f"not an AKP COSE_Key (kty={k.get(KTY) if isinstance(k, dict) else k!r})")
    if k.get(ALG) is None:
        raise ValueError("AKP COSE_Key without alg")
    if k[ALG] != ALGS[alg]:
        raise ValueError(f"key alg {k[ALG]} != {ALGS[alg]}")
    pub = PUB[k[ALG]].from_public_bytes(k[AKP_PUB])
    if not private:
        return pub
    seed = k.get(AKP_PRIV)
    if not isinstance(seed, bytes) or len(seed) != 32:
        raise ValueError("priv is not a 32-byte seed")
    sk = PRIV[k[ALG]].from_seed_bytes(seed)
    if sk.public_key().public_bytes_raw() != k[AKP_PUB]:
        raise ValueError("pub does not match the key derived from priv")
    return sk


def sig_structure(protected, payload):
    return cbor2.dumps(["Signature1", protected, b"", payload])


def run(job):
    op, alg = job["op"], job.get("alg")
    if op == "keygen":
        seed = secrets.token_bytes(32)
        a = ALGS[alg]
        pub = PRIV[a].from_seed_bytes(seed).public_key().public_bytes_raw()
        with open(job["out_pub"], "wb") as f:
            f.write(cbor2.dumps({KTY: KTY_AKP, ALG: a, AKP_PUB: pub}))
        with open(job["out_priv"], "wb") as f:
            f.write(cbor2.dumps({KTY: KTY_AKP, ALG: a, AKP_PUB: pub, AKP_PRIV: seed}))
        return None
    if op == "sign":
        sk = load_key(job["priv"], alg, True)
        payload = read(job["payload"])
        protected = cbor2.dumps({H_ALG: ALGS[alg]})
        sig = sk.sign(sig_structure(protected, payload))
        with open(job["out"], "wb") as f:
            f.write(cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, sig])))
        return None
    if op == "verify":
        pk = load_key(job["pub"], alg, False)
        msg = cbor2.loads(read(job["token"]))
        if isinstance(msg, cbor2.CBORTag):
            if msg.tag != 18:
                raise ValueError(f"unexpected CBOR tag {msg.tag}")
            msg = msg.value
        if not isinstance(msg, (list, tuple)) or len(msg) != 4:
            raise ValueError("not a COSE_Sign1 array")
        protected, _unprotected, payload, sig = msg
        ph = cbor2.loads(protected) if protected else {}
        if ph.get(H_ALG) != ALGS[alg]:
            raise ValueError(f"protected alg {ph.get(H_ALG)} not accepted")
        if ph.get(H_CRIT):
            raise ValueError(f"unsupported critical header parameter(s) {ph[H_CRIT]}")
        pk.verify(sig, sig_structure(protected, payload))
        return payload.hex()
    if op == "import_pub":
        k = cbor2.loads(read(job["key"]))
        if AKP_PRIV in k:
            raise ValueError("public COSE_Key contains priv")
        load_key(job["key"], alg, False)
        return None
    raise ValueError(f"unknown op {op}")


def main():
    jobs = json.load(open(sys.argv[1], encoding="utf-8"))["jobs"]
    with open(sys.argv[2], "w", encoding="utf-8") as out:
        for job in jobs:
            try:
                res = {"id": job["id"], "ok": True, "error": None, "value": run(job)}
            except Exception as e:  # record and continue
                res = {"id": job["id"], "ok": False, "error": f"{type(e).__name__}: {e}", "value": None}
            out.write(json.dumps(res) + "\n")


if __name__ == "__main__":
    main()
