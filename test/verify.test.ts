import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, throws } from 'node:assert';
import { runInNewContext } from 'node:vm';
import { isCanonical, verify } from '../src/verify.ts';
import { katCases, vector } from './utils.ts';

const NOT_CANONICAL = new Set(['second-counter-in-layer-0']);
const SLOW = process.argv.includes('slow');
const EMPTY = new Uint8Array(0);

describe('verify', () => {
  should('match the predicate matrix for all 36 labelled cases', () => {
    const { cases } = katCases();
    let valid = 0;
    for (const c of cases) {
      const v = verify(c.signature, c.message, c.publicKey, c.context);
      const canon = isCanonical(c.signature, c.message, c.publicKey, c.context);
      eql(v, c.valid, `verify ${c.name}`);
      eql(canon, c.valid && !NOT_CANONICAL.has(c.name), `isCanonical ${c.name}`);
      if (v) valid++;
    }
    eql(valid, 11);
  });

  should('accept the ten binary fixtures with the empty context', () => {
    const pk = vector('pk.bin');
    for (let n = 130; n < 140; n++) {
      const msg = vector(`${n}.msg`);
      const sig = vector(`${n}.sig`);
      eql(verify(sig, msg, pk, EMPTY), true, `fixture ${n}`);
      eql(isCanonical(sig, msg, pk, EMPTY), true, `fixture ${n}`);
    }
  });

  should('reject every wrong signature and public key length', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    const lengths = SLOW ? Array.from({ length: sig.length }, (_, i) => i) : [0, 1, 7811];
    for (const len of [...lengths, 7813, 8000, 15624]) {
      const resized = new Uint8Array(len);
      resized.set(sig.subarray(0, Math.min(len, sig.length)));
      eql(verify(resized, msg, pk, EMPTY), false, `signature length ${len}`);
      eql(isCanonical(resized, msg, pk, EMPTY), false, `signature length ${len}`);
    }
    for (let len = 0; len < 80; len++) {
      if (len === 40) continue;
      const resized = new Uint8Array(len);
      resized.set(pk.subarray(0, Math.min(len, 40)));
      eql(verify(sig, msg, resized, EMPTY), false, `public key length ${len}`);
    }
    eql(verify(sig, EMPTY, pk, EMPTY), false);
  });

  should('reject another context, or context bytes moved into the message', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    for (const len of [1, 15, 254, 255, 256]) {
      eql(verify(sig, msg, pk, new Uint8Array(len)), false, `context ${len}`);
      eql(isCanonical(sig, msg, pk, new Uint8Array(len)), false, `context ${len}`);
    }
    eql(verify(sig, msg.subarray(4), pk, msg.subarray(0, 4)), false);
  });

  should('reject a change to any byte (Rust mutation schedule)', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    const step = SLOW ? 1 : 7; // the full sweep runs in the slow suite
    for (let pos = 0; pos < sig.length; pos += step) {
      const changed = sig.slice();
      changed[pos] ^= 1 << (pos % 8);
      eql(verify(changed, msg, pk, EMPTY), false, `signature byte ${pos}`);
    }
    for (let pos = 0; pos < pk.length; pos++) {
      const changed = pk.slice();
      changed[pos] ^= 1 << (pos % 8);
      eql(verify(sig, msg, changed, EMPTY), false, `public key byte ${pos}`);
    }
    for (let pos = 0; pos < msg.length; pos++) {
      const changed = msg.slice();
      changed[pos] ^= 1 << (pos % 8);
      eql(verify(sig, changed, pk, EMPTY), false, `message byte ${pos}`);
    }
  });

  (SLOW ? should : should.skip)('reject all eight single-bit changes per byte (slow)', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    for (let pos = 0; pos < sig.length; pos++)
      for (let bit = 0; bit < 8; bit++) {
        sig[pos] ^= 1 << bit;
        eql(verify(sig, msg, pk, EMPTY), false, `byte ${pos} bit ${bit}`);
        sig[pos] ^= 1 << bit;
      }
  });

  should('accept Buffer, unaligned and foreign-realm views; leave inputs unchanged', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    const copies = [sig.slice(), msg.slice(), pk.slice()];
    eql(verify(Buffer.from(sig), Buffer.from(msg), Buffer.from(pk), Buffer.alloc(0)), true);
    for (let offset = 1; offset < 8; offset++) {
      const unaligned = (x: Uint8Array) => {
        const buf = new Uint8Array(x.length + offset + 3).fill(0xee);
        buf.set(x, offset);
        return buf.subarray(offset, offset + x.length);
      };
      eql(verify(unaligned(sig), unaligned(msg), unaligned(pk), EMPTY), true, `offset ${offset}`);
    }
    const foreign = (x: Uint8Array) => runInNewContext('(b) => new Uint8Array(b)')(Array.from(x));
    eql(verify(foreign(sig), foreign(msg), foreign(pk), foreign(EMPTY)), true);
    eql([sig, msg, pk], copies);
  });

  should('ignore subclass overrides of length, subarray, buffer, byteOffset and byteLength', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    // A decoy holding a valid signature: reading through the overridden getters would accept.
    const decoy = Uint8Array.from(sig).buffer;
    class Liar extends Uint8Array {
      override get length() {
        return 7812;
      }
      override get buffer(): any {
        return decoy;
      }
      override get byteOffset() {
        return 0;
      }
      override get byteLength() {
        return 7812;
      }
      override subarray(): any {
        throw new Error('subarray called');
      }
    }
    const lying = new Liar(sig.length - 1);
    lying.set(sig.subarray(0, sig.length - 1));
    eql(verify(lying, msg, pk, EMPTY), false);
    const honest = new Liar(sig.length);
    honest.set(sig);
    eql(verify(honest, msg, pk, EMPTY), true);
  });

  should('throw TypeError on programmer errors, never on invalid data', () => {
    const pk = vector('pk.bin');
    const msg = vector('130.msg');
    const sig = vector('130.sig');
    const v = verify as any;
    throws(() => v(sig, msg, pk), TypeError); // context is required
    throws(() => v(sig, msg, pk, EMPTY, EMPTY), TypeError);
    for (const bad of [
      '00',
      [0],
      null,
      undefined,
      {},
      new Uint16Array(4),
      new DataView(new ArrayBuffer(4)),
    ]) {
      throws(() => v(bad, msg, pk, EMPTY), TypeError);
      throws(() => v(sig, bad, pk, EMPTY), TypeError);
      throws(() => v(sig, msg, bad, EMPTY), TypeError);
      throws(() => v(sig, msg, pk, bad), TypeError);
      throws(() => (isCanonical as any)(sig, msg, pk, bad), TypeError);
    }
    const shared = new Uint8Array(new SharedArrayBuffer(sig.length));
    shared.set(sig);
    throws(() => v(shared, msg, pk, EMPTY), TypeError);
    const resizable = new Uint8Array(new (ArrayBuffer as any)(40, { maxByteLength: 80 }));
    throws(() => v(sig, msg, resizable, EMPTY), TypeError);
    const detached = pk.slice();
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    throws(() => v(sig, msg, detached, EMPTY), TypeError);
  });
});

export {};
