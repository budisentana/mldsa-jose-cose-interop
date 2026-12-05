// Harness CLI for panva/jose (see docs/cli-protocol.md).
import { readFileSync, writeFileSync } from 'node:fs';
import * as jose from 'jose';

const readJson = (p) => JSON.parse(readFileSync(p, 'utf8'));

async function run(job) {
  switch (job.op) {
    case 'keygen': {
      const { publicKey, privateKey } = await jose.generateKeyPair(job.alg, { extractable: true });
      const priv = { ...(await jose.exportJWK(privateKey)), alg: job.alg };
      const pub = { ...(await jose.exportJWK(publicKey)), alg: job.alg };
      writeFileSync(job.out_priv, JSON.stringify(priv));
      writeFileSync(job.out_pub, JSON.stringify(pub));
      return null;
    }
    case 'sign': {
      const key = await jose.importJWK(readJson(job.priv), job.alg);
      const payload = readFileSync(job.payload);
      const tok = await new jose.CompactSign(payload)
        .setProtectedHeader({ alg: job.alg, typ: 'JWT' })
        .sign(key);
      writeFileSync(job.out, tok);
      return null;
    }
    case 'verify': {
      const key = await jose.importJWK(readJson(job.pub), job.alg);
      const tok = readFileSync(job.token, 'utf8').trim();
      const { payload } = await jose.compactVerify(tok, key, { algorithms: [job.alg] });
      return new TextDecoder().decode(payload);
    }
    case 'import_pub': {
      const key = await jose.importJWK(readJson(job.jwk), job.alg);
      if (key.type !== 'public') throw new Error(`expected public key, got ${key.type}`);
      return null;
    }
    case 'thumbprint':
      return await jose.calculateJwkThumbprint(readJson(job.jwk), 'sha256');
    default:
      throw new Error(`unknown op ${job.op}`);
  }
}

const jobs = readJson(process.argv[2]).jobs;
const lines = [];
for (const job of jobs) {
  try {
    lines.push(JSON.stringify({ id: job.id, ok: true, error: null, value: await run(job) }));
  } catch (e) {
    lines.push(JSON.stringify({ id: job.id, ok: false, error: `${e.name}${e.code ? ` (${e.code})` : ""}: ${e.message}`, value: null }));
  }
}
writeFileSync(process.argv[3], lines.join('\n') + '\n');
