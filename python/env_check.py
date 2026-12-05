"""Smoke check: jwcrypto ML-DSA JWTs with RFC 9964 AKP keys."""
import json

from jwcrypto import jwk, jwt

for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
    key = jwk.JWK.generate(kty="AKP", alg=alg)
    priv = json.loads(key.export())
    tok = jwt.JWT(header={"alg": alg}, claims={"sub": "env-check"})
    tok.make_signed_token(key)
    s = tok.serialize()
    pub = jwk.JWK(**json.loads(key.export_public()))
    ok = jwt.JWT(key=pub, jwt=s, algs=[alg]).claims
    print(f"python jwcrypto {alg} kty={priv['kty']} priv_b64={len(priv['priv'])} "
          f"token={len(s)} verify={json.loads(ok)['sub'] == 'env-check'}")
