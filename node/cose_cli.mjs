// COSE harness CLI for @ldclabs/cose-ts (see docs/cli-protocol.md).
import { readFileSync, writeFileSync } from 'node:fs';
import { MLDSAKey } from '@ldclabs/cose-ts/mldsa';
import { Sign1Message } from '@ldclabs/cose-ts/sign1';
import * as iana from '@ldclabs/cose-ts/iana';

const ALGS = { 'ML-DSA-44': iana.AlgorithmML_DSA_44, 'ML-DSA-65': iana.AlgorithmML_DSA_65, 'ML-DSA-87': iana.AlgorithmML_DSA_87 };

function loadKey(path, alg) {
  const key = MLDSAKey.fromBytes(readFileSync(path));
  if (key.alg !== ALGS[alg]) throw new Error(`key alg ${key.alg} != ${ALGS[alg]}`);
  return key;
}

async function run(job) {
  switch (job.op) {
    case 'keygen': {
      const key = MLDSAKey.generate(ALGS[job.alg]);
      writeFileSync(job.out_priv, key.toBytes());
      writeFileSync(job.out_pub, key.public().toBytes());
      return null;
    }
    case 'sign': {
      const key = loadKey(job.priv, job.alg);
      const msg = new Sign1Message(readFileSync(job.payload));
      writeFileSync(job.out, Sign1Message.withTag(msg.toBytes(key)));
      return null;
    }
    case 'verify': {
      const key = loadKey(job.pub, job.alg);
      const msg = Sign1Message.fromBytes(key, readFileSync(job.token));
      return Buffer.from(msg.payload).toString('hex');
    }
    case 'import_pub': {
      const key = loadKey(job.key, job.alg);
      if (key.has(iana.AKPKeyParameterPriv)) throw new Error('public COSE_Key contains priv');
      return null;
    }
    default:
      throw new Error(`unknown op ${job.op}`);
  }
}

const jobs = JSON.parse(readFileSync(process.argv[2], 'utf8')).jobs;
const lines = [];
for (const job of jobs) {
  try {
    lines.push(JSON.stringify({ id: job.id, ok: true, error: null, value: await run(job) }));
  } catch (e) {
    lines.push(JSON.stringify({ id: job.id, ok: false, error: `${e.name}${e.code ? ` (${e.code})` : ''}: ${e.message}`, value: null }));
  }
}
writeFileSync(process.argv[3], lines.join('\n') + '\n');
