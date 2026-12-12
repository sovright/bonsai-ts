import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql } from 'node:assert';
import { COUNTERS } from '../src/_hash.ts';
import { isCanonical, verify } from '../src/verify.ts';
import { katCases, vector } from './utils.ts';

const EMPTY = new Uint8Array(0);

function count(fn: () => void) {
  Object.assign(COUNTERS, { on: true, f: 0, h: 0, t: 0, g: 0, d: 0 });
  try {
    fn();
    const { f, h, t, g, d } = COUNTERS;
    return { f, h, t, g, d };
  } finally {
    COUNTERS.on = false;
  }
}

// Reference: tests/verification_cost.rs and tests/rejection_cost.rs at the pinned commit.
describe('verification cost', () => {
  should('cost 435 F, 212 H, 4 T, 3 G and one digest for a valid signature', () => {
    const pk = vector('pk.bin');
    for (let n = 130; n < 140; n++) {
      const cost = count(() =>
        eql(verify(vector(`${n}.sig`), vector(`${n}.msg`), pk, EMPTY), true)
      );
      eql(cost, { f: 435, h: 212, t: 4, g: 3, d: 1 }, `fixture ${n}`);
    }
  });

  should('cost no hash at all for bad lengths or an over-long context', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    const none = { f: 0, h: 0, t: 0, g: 0, d: 0 };
    eql(
      count(() => verify(sig.subarray(1), msg, pk, EMPTY)),
      none
    );
    eql(
      count(() => verify(sig, msg, pk.subarray(1), EMPTY)),
      none
    );
    eql(
      count(() => verify(sig, msg, pk, new Uint8Array(256))),
      none
    );
    eql(
      count(() => isCanonical(sig, msg, pk, new Uint8Array(256))),
      none
    );
  });

  should('stop at the first failed digit check, before any WOTS step', () => {
    const { cases } = katCases();
    const c = cases.find((x) => x.name === 'digit-sum-wrong-in-layer-0')!;
    const cost = count(() => verify(c.signature, c.message, c.publicKey, c.context));
    eql(cost, { f: 18, h: 180, t: 1, g: 1, d: 1 });
  });

  should('never scan predecessors for an invalid signature', () => {
    const { cases } = katCases();
    for (const c of cases.filter((x) => !x.valid)) {
      const plain = count(() => verify(c.signature, c.message, c.publicKey, c.context));
      const canon = count(() => isCanonical(c.signature, c.message, c.publicKey, c.context));
      eql(canon, plain, c.name);
    }
  });
});

export {};
