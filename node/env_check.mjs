// Smoke check: panva/jose (JOSE) and @ldclabs/cose-ts (COSE) with ML-DSA.
import * as jose from 'jose';
import { MLDSAKey } from '@ldclabs/cose-ts/mldsa';
import { Sign1Message } from '@ldclabs/cose-ts/sign1';
import * as iana from '@ldclabs/cose-ts/iana';

for (const alg of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']) {
  const { publicKey, privateKey } = await jose.generateKeyPair(alg, { extractable: true });
  const jwk = await jose.exportJWK(privateKey);
  const t = await new jose.SignJWT({ sub: 'env-check' }).setProtectedHeader({ alg }).sign(privateKey);
  const r = await jose.jwtVerify(t, publicKey, { algorithms: [alg] });
  console.log(`node jose ${alg} kty=${jwk.kty} priv_b64=${jwk.priv.length} token=${t.length} verify=${r.payload.sub === 'env-check'}`);
}
const coseAlgs = { 'ML-DSA-44': iana.AlgorithmML_DSA_44, 'ML-DSA-65': iana.AlgorithmML_DSA_65, 'ML-DSA-87': iana.AlgorithmML_DSA_87 };
for (const [name, alg] of Object.entries(coseAlgs)) {
  const key = MLDSAKey.generate(alg);
  const msg = new Sign1Message(new TextEncoder().encode('env-check'));
  const bytes = msg.toBytes(key);
  const back = Sign1Message.fromBytes(key.public(), bytes);
  console.log(`node cose-ts ${name} sign1=${bytes.length} verify=${new TextDecoder().decode(back.payload) === 'env-check'}`);
}
