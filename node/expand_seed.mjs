// Prints the FIPS 204 expanded private key and public key for a 32-byte seed.
// Usage: node expand_seed.mjs ML-DSA-65 <seed-hex>   ->  {"pub": hex, "expanded": hex}
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const impl = { 'ML-DSA-44': ml_dsa44, 'ML-DSA-65': ml_dsa65, 'ML-DSA-87': ml_dsa87 }[process.argv[2]];
const seed = Uint8Array.from(Buffer.from(process.argv[3], 'hex'));
const { publicKey, secretKey } = impl.keygen(seed);
console.log(JSON.stringify({
  pub: Buffer.from(publicKey).toString('hex'),
  expanded: Buffer.from(secretKey).toString('hex'),
}));
