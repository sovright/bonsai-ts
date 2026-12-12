import { fromSeed } from '../src/sign.ts';
import { isCanonical, verify } from '../src/verify.ts';

// Public test material only. Reports median and p95 per operation on this host.
function bench(name: string, n: number, fn: () => void) {
  fn(); // warm up
  const t: number[] = [];
  for (let i = 0; i < n; i++) {
    const s = performance.now();
    fn();
    t.push(performance.now() - s);
  }
  t.sort((a, b) => a - b);
  const q = (p: number) => t[Math.min(t.length - 1, Math.floor(p * t.length))].toFixed(2);
  console.log(
    `${name.padEnd(34)} p50 ${q(0.5).padStart(9)} ms   p95 ${q(0.95).padStart(9)} ms   n=${n}`
  );
}

const S = new Uint8Array(20).fill(2);
const ctx = new TextEncoder().encode('ZcashT');
const msg = new Uint8Array(32).fill(7);
let key = fromSeed('regular', new Uint8Array(40).fill(1), S);
const pk = key.publicKey();
const sig = key.sign(msg, ctx);
const bad = sig.slice();
bad[4000] ^= 1;

bench('verify (valid)', 200, () => verify(sig, msg, pk, ctx));
bench('verify (bad layer-0 WOTS value)', 200, () => verify(bad, msg, pk, ctx));
bench('isCanonical (valid)', 50, () => isCanonical(sig, msg, pk, ctx));
bench('regular setup (fromSeed)', 10, () => fromSeed('regular', new Uint8Array(40), S).destroy());
bench('regular sign, 32-byte ZcashT (checked)', 20, () => key.sign(msg, ctx));
key.destroy();
if (process.argv.includes('custody')) {
  bench('custody setup (fromSeed)', 1, () => {
    key = fromSeed('custody', new Uint8Array(40).fill(3), S);
  });
  bench('custody sign (checked)', 10, () => key.sign(msg, ctx));
  key.destroy();
}
