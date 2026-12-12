import { bytesToHex } from '@noble/hashes/utils.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fromSeed } from '../src/sign.ts';
import { isCanonical, verify } from '../src/verify.ts';

// Differential tests against the pinned Rust reference and the upstream Python verifier.
// Build the oracle first: (cd test/oracle && cargo build --release). Reference checkout:
// BONSAI_REF, default ../bonsai-ref next to this package.
const here = dirname(fileURLToPath(import.meta.url));
const REF = process.env.BONSAI_REF ?? join(here, '..', '..', 'bonsai-ref');
const RUST = join(here, 'oracle', 'target', 'release', 'bonsai-oracle');
const PY = join(here, 'oracle', 'verify_py.py');
const SLOW = process.argv.includes('slow');
const available = existsSync(RUST) && existsSync(join(REF, 'host', 'verify.py'));

const enc = (b: Uint8Array) => (b.length ? bytesToHex(b) : '-');
function rust(lines: string[]): string[] {
  const out = execFileSync(RUST, { input: lines.join('\n') + '\n', maxBuffer: 1 << 28 });
  return out.toString().trim().split('\n');
}
function python(lines: string[]): string[] {
  const out = execFileSync('python3', ['-I', PY, REF], {
    input: lines.join('\n') + '\n',
    maxBuffer: 1 << 28,
  });
  return out.toString().trim().split('\n');
}

// Deterministic generator (xorshift32), so a failure is reproducible from its seed.
function rng(seed: number) {
  let x = seed >>> 0 || 1;
  const next = () => {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    return (x >>>= 0);
  };
  const bytes = (n: number) => Uint8Array.from({ length: n }, () => next() & 0xff);
  const pick = <T>(xs: T[]) => xs[next() % xs.length];
  return { next, bytes, pick };
}

describe('crosstest', () => {
  should('agree with Rust signatures and Rust/Python verdicts on fresh keys', () => {
    if (!available) {
      console.log('SKIPPED crosstest: build test/oracle and set BONSAI_REF');
      return;
    }
    const seed = Number(process.env.CROSSTEST_SEED ?? 0xb0a5a1);
    const r = rng(seed);
    const keys = SLOW ? 12 : 4;
    const sigReq: string[] = [];
    const checks: { pk: Uint8Array; msg: Uint8Array; ctx: Uint8Array; sig: Uint8Array }[] = [];
    const jsSigs: string[] = [];
    for (let i = 0; i < keys; i++) {
      const K = r.bytes(40);
      const S = r.bytes(20);
      const Khex = bytesToHex(K);
      const key = fromSeed('regular', K, S);
      const pk = key.publicKey();
      for (let j = 0; j < 3; j++) {
        const msg = r.bytes(r.pick([0, 1, 32, 36, 63, 64, 65, 127, 128, 129, 1000]));
        const ctx = r.bytes(r.pick([0, 0, 1, 6, 15, 254, 255]));
        const sig = key.sign(msg, ctx);
        jsSigs.push(bytesToHex(sig));
        sigReq.push(['sign', 'regular', Khex, bytesToHex(S), enc(msg), enc(ctx)].join(' '));
        checks.push({ pk, msg, ctx, sig });
        // One single-field mutation per signature: a bit of sig, msg, ctx or pk, or a context move.
        const which = r.pick(['sig', 'pk', 'msg', 'ctx', 'move']);
        const m = { pk: pk.slice(), msg: msg.slice(), ctx: ctx.slice(), sig: sig.slice() };
        const flip = (b: Uint8Array) => {
          if (b.length) b[r.next() % b.length] ^= 1 << (r.next() % 8);
        };
        if (which === 'move' && msg.length) {
          m.ctx = Uint8Array.from([...ctx, msg[0]]).subarray(0, 255);
          m.msg = msg.subarray(1);
        } else flip((m as any)[which === 'move' ? 'sig' : which]);
        checks.push(m);
      }
      key.destroy();
    }
    eql(rust(sigReq), jsSigs, `seed ${seed}: Rust signatures`);
    const req = checks.map((c) => [enc(c.pk), enc(c.msg), enc(c.ctx), enc(c.sig)].join(' '));
    const js = checks.map((c) => String(+verify(c.sig, c.msg, c.pk, c.ctx)));
    const jsCanon = checks.map((c) => String(+isCanonical(c.sig, c.msg, c.pk, c.ctx)));
    eql(rust(req.map((l) => 'verify ' + l)), js, `seed ${seed}: Rust verify`);
    eql(rust(req.map((l) => 'canon ' + l)), jsCanon, `seed ${seed}: Rust is_canonical`);
    eql(python(req), js, `seed ${seed}: Python verify`);
    eql(js.filter((x) => x === '1').length >= keys * 3, true);
  });

  should('match Rust public keys for both modes (custody: slow)', () => {
    if (!available) return;
    const r = rng(7);
    const modes = SLOW ? ['regular', 'custody'] : ['regular'];
    for (const mode of modes) {
      const K = r.bytes(40);
      const S = r.bytes(20);
      const line = ['pk', mode, bytesToHex(K), bytesToHex(S)].join(' ');
      const key = fromSeed(mode as any, K, S);
      eql(rust([line]), [bytesToHex(key.publicKey())], mode);
      key.destroy();
    }
  });
});

export {};
