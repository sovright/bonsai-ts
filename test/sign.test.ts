import { bytesToHex, hexToBytes } from '@noble/hashes/utils.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepStrictEqual, throws } from 'node:assert';
import { fromSeed, type SigningKey } from '../src/sign.ts';
import { Hashes } from '../src/_hash.ts';
import { isCanonical, verify } from '../src/verify.ts';
import { honestCases, vector } from './utils.ts';

const SLOW = process.argv.includes('slow');
const EMPTY = new Uint8Array(0);

/** Groups the honest cases by (mode, K, S): six prepared keys, two of them custody. */
function byKey(mode: string) {
  const groups = new Map<string, ReturnType<typeof honestCases>>();
  for (const c of honestCases().filter((x) => x.raw.mode === mode)) {
    const id = [c.raw.mode, c.raw.secret, c.raw.pk_seed].join('/');
    groups.set(id, [...(groups.get(id) ?? []), c]);
  }
  return [...groups.values()];
}

function checkGroup(group: ReturnType<typeof honestCases>) {
  const { mode, secret, pk_seed } = group[0].raw;
  // Decode a new disposable K for every prepared key: fromSeed wipes it.
  const K = hexToBytes(secret);
  const key = fromSeed(mode, K, hexToBytes(pk_seed));
  eql(K, new Uint8Array(40), 'K wiped');
  try {
    eql(key.mode, mode);
    for (const c of group) {
      eql(bytesToHex(key.publicKey()), c.raw.public_key, c.name);
      const sig = key.sign(c.message, c.context);
      eql(bytesToHex(sig), c.raw.signature, c.name);
      // Reused prepared key: same bytes again.
      eql(key.sign(c.message, c.context), sig, c.name);
    }
  } finally {
    key.destroy();
  }
}

describe('sign', () => {
  should('match all seven regular signatures byte for byte (four keys)', () => {
    const groups = byKey('regular');
    eql(groups.length, 4);
    eql(groups.flat().length, 7);
    for (const g of groups) checkGroup(g);
  });

  const slow = SLOW ? should : should.skip;
  slow('match all three custody signatures byte for byte (slow: two 65,536-leaf trees)', () => {
    const groups = byKey('custody');
    eql(groups.length, 2);
    for (const g of groups) checkGroup(g);
  });

  should('reproduce fixtures 130..139 from the fixture key with the empty context', () => {
    const c = honestCases().find((x) => x.name === 'fixture-key-message-130')!;
    const key = fromSeed('regular', hexToBytes(c.raw.secret), hexToBytes(c.raw.pk_seed));
    try {
      eql(key.publicKey(), vector('pk.bin'));
      for (let n = 130; n < 140; n++)
        eql(key.sign(vector(`${n}.msg`), EMPTY), vector(`${n}.sig`), `fixture ${n}`);
    } finally {
      key.destroy();
    }
  });

  should('sign fresh keys whose signatures verify, are canonical and bind the context', () => {
    for (let i = 0; i < 3; i++) {
      const K = new Uint8Array(40).fill(i + 1);
      const S = new Uint8Array(20).fill(0x40 + i);
      const key = fromSeed('regular', K, S);
      const pk = key.publicKey();
      for (const [msg, ctx] of [
        [EMPTY, EMPTY],
        [new Uint8Array(32).fill(5), new TextEncoder().encode('ZcashT')],
        [new Uint8Array(1000).fill(9), new Uint8Array(255).fill(1)],
      ]) {
        const sig = key.sign(msg, ctx);
        eql(verify(sig, msg, pk, ctx), true);
        eql(isCanonical(sig, msg, pk, ctx), true);
        eql(verify(sig, msg, pk, EMPTY), ctx.length === 0);
      }
      key.destroy();
    }
  });

  should('derive different secrets when either half of K changes', () => {
    const base = new Uint8Array(40).fill(1);
    const S = new Uint8Array(20).fill(2);
    const pk = (K: Uint8Array) => {
      const key = fromSeed('regular', K, S);
      const out = key.publicKey();
      key.destroy();
      return out;
    };
    const p0 = pk(base.slice());
    const lo = base.slice();
    lo[0] ^= 1;
    const hi = base.slice();
    hi[39] ^= 1;
    notDeepStrictEqual(pk(lo), p0);
    notDeepStrictEqual(pk(hi), p0);
  });
});

describe('key lifecycle', () => {
  const S = () => new Uint8Array(20).fill(2);
  const K = () => new Uint8Array(40).fill(1);

  should('reject bad arguments with TypeError/RangeError and leave inputs untouched', () => {
    const f = fromSeed as any;
    const k = K();
    const s = S();
    throws(() => f('regular', k), TypeError);
    throws(() => f('regular', k, s, s), TypeError);
    throws(() => f('Regular', k, s), TypeError);
    throws(() => f(0, k, s), TypeError);
    throws(() => f('regular', Array.from(k), s), TypeError);
    throws(() => f('regular', bytesToHex(k), s), TypeError);
    throws(() => f('regular', k, new Uint16Array(10)), TypeError);
    throws(() => f('regular', k.subarray(1), s), RangeError);
    throws(() => f('regular', new Uint8Array(41), s), RangeError);
    throws(() => f('regular', k, s.subarray(1)), RangeError);
    const both = new Uint8Array(60).fill(1);
    throws(() => f('regular', both.subarray(0, 40), both.subarray(39, 59)), RangeError);
    eql(k, K(), 'K untouched after rejected calls');
    eql(s, S());
    eql(both, new Uint8Array(60).fill(1));
  });

  should('accept adjacent K and S in one buffer, wipe only K', () => {
    const buf = new Uint8Array(70).fill(0xcc);
    buf.set(K(), 5);
    buf.set(S(), 45);
    const key = fromSeed('regular', Buffer.from(buf.buffer, 5, 40), buf.subarray(45, 65));
    eql(buf.subarray(0, 5), new Uint8Array(5).fill(0xcc));
    eql(buf.subarray(5, 45), new Uint8Array(40));
    eql(buf.subarray(45, 65), S());
    eql(buf.subarray(65), new Uint8Array(5).fill(0xcc));
    eql(key.publicKey().subarray(0, 20), S());
    key.destroy();
  });

  should('return a frozen handle with fresh outputs', () => {
    const key = fromSeed('regular', K(), S());
    eql(Object.isFrozen(key), true);
    eql(Object.keys(key).sort(), ['destroy', 'mode', 'publicKey', 'sign']);
    const a = key.publicKey();
    a.fill(0);
    notDeepStrictEqual(key.publicKey(), a);
    const s1 = key.sign(EMPTY, EMPTY);
    s1.fill(0);
    notDeepStrictEqual(key.sign(EMPTY, EMPTY), s1);
    key.destroy();
  });

  should('refuse use after destroy and allow destroy twice', () => {
    const key: SigningKey = fromSeed('regular', K(), S());
    key.destroy();
    key.destroy();
    throws(() => key.sign(EMPTY, EMPTY), /destroyed/);
    throws(() => key.publicKey(), /destroyed/);
  });

  should('destroy the key and return nothing when one pass is faulted', () => {
    // Fault a single F output in the first pass only: the two candidates differ.
    const key = fromSeed('regular', K(), S());
    const good = key.sign(EMPTY, EMPTY);
    const original = Hashes.prototype.f;
    let armed = true;
    Hashes.prototype.f = function (this: Hashes, ...args: Parameters<typeof original>) {
      const out = original.apply(this, args);
      if (!armed) return out;
      armed = false;
      const faulty = Uint8Array.from(out);
      faulty[0] ^= 1;
      return faulty;
    };
    let result: Uint8Array | undefined;
    try {
      throws(() => {
        result = key.sign(EMPTY, EMPTY);
      }, /self-check failed/);
    } finally {
      Hashes.prototype.f = original;
    }
    eql(armed, false);
    eql(result, undefined);
    throws(() => key.sign(EMPTY, EMPTY), /destroyed/);
    throws(() => key.publicKey(), /destroyed/);
    eql(good.length, 7812);
  });

  should('validate sign arguments', () => {
    const key = fromSeed('regular', K(), S());
    const sign = key.sign as any;
    throws(() => sign(EMPTY), TypeError);
    throws(() => sign('hi', EMPTY), TypeError);
    throws(() => sign(EMPTY, EMPTY, EMPTY), TypeError);
    throws(() => sign(EMPTY, new Uint8Array(256)), RangeError);
    eql(
      verify(sign(EMPTY, new Uint8Array(255)), EMPTY, key.publicKey(), new Uint8Array(255)),
      true
    );
    key.destroy();
  });
});

export {};
