import { blake2b, blake2s } from '@noble/hashes/blake2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import { describe, should } from '@paulmillr/jsbt/test.js';
import { deepStrictEqual as eql, notDeepStrictEqual } from 'node:assert';
import {
  bits,
  digitsQualify,
  Hashes,
  messageDigest,
  readBe32,
  writeAddress,
} from '../src/_hash.ts';
import { deriveSecrets, omittedSibling, type KeyState } from '../src/_key.ts';
import {
  parameterBlock,
  PERS_DGS,
  PERS_MSG,
  PERS_WOT,
  PRUNED_POSITION_BITS,
  WOTS_OFFSETS,
} from '../src/_params.ts';
import { forsPublicKey } from '../src/_tree.ts';
import { honestCases, katCases } from './utils.ts';

// An independent bit reader: strings, no shifts.
const bitString = (b: Uint8Array) => Array.from(b, (x) => x.toString(2).padStart(8, '0')).join('');

describe('hash and layout', () => {
  should('rebuild all 171 bytes of P and its BLAKE2b-512 digest', () => {
    const { kat } = katCases();
    const P = parameterBlock();
    eql(P.length, 171);
    eql(bytesToHex(P), kat.parameter_block);
    eql(bytesToHex(blake2b(P)), kat.parameter_block_blake2b);
    // dkLen: 20 is a different function from truncating the 64-byte digest.
    notDeepStrictEqual(blake2b(P, { dkLen: 20 }), blake2b(P).slice(0, 20));
  });

  should('agree with an independent bit reader at every offset and width', () => {
    const data = new Uint8Array(64);
    for (let i = 0; i < 64; i++) data[i] = (i * 167 + 13) & 0xff;
    const s = bitString(data);
    for (let start = 0; start < 512 - 32; start += 3)
      for (const count of [1, 3, 10, 31, 32])
        eql(bits(data, start, count), parseInt(s.slice(start, start + count), 2));
    for (const x of [0, 1, 0x7fffffff, 0x80000000, 0xffffffff]) {
      const b = new Uint8Array(4);
      new DataView(b.buffer).setUint32(0, x);
      eql(readBe32(b, 0), x);
      eql(bits(b, 0, 32), x);
    }
    // Flip each bit of a synthetic digest and compare the FORS/J split to the string reader.
    for (let bit = 0; bit < 212; bit++) {
      const d = new Uint8Array(64);
      d[bit >>> 3] = 0x80 >>> (bit & 7);
      const t = bitString(d);
      for (let tree = 0; tree < 18; tree++)
        eql(bits(d, tree * 10, 10), parseInt(t.slice(tree * 10, tree * 10 + 10), 2));
      eql(bits(d, 180, 32), parseInt(t.slice(180, 212), 2));
    }
  });

  should('write all 22 address bytes, zeroing stale words', () => {
    const out = new Uint8Array(30).fill(0xaa);
    writeAddress(out, 4, 2, 0xffffff, 6, 0xffffffff, 0x80000000, 7);
    eql(
      bytesToHex(out.subarray(4, 26)),
      '02' + '00000000' + '00ffffff' + '06' + 'ffffffff' + '80000000' + '00000007'
    );
    eql(out[3], 0xaa);
    eql(out[26], 0xaa);
    writeAddress(out, 4, 0, 0, 0, 0, 0, 0);
    eql(bytesToHex(out.subarray(4, 26)), '00'.repeat(22));
  });

  should('reproduce every recorded intermediate of the ten honest traces', () => {
    let randomizers = 0;
    let digitHashes = 0;
    let siblings = 0;
    for (const c of honestCases()) {
      const v = c.raw;
      const mode = v.mode as 'regular' | 'custody';
      const S = hexToBytes(v.pk_seed);
      const [seed, prf] = deriveSecrets(hexToBytes(v.secret), mode);
      eql(bytesToHex(seed), v.derived_sk_seed, c.name);
      eql(bytesToHex(prf), v.derived_sk_prf, c.name);
      const framed = { context: c.context, message: c.message };
      const R = c.signature.subarray(0, 20);
      const digest = messageDigest(R, c.publicKey, framed);
      eql(digest.index, v.hypertree_index, c.name);
      eql(digest.leaves, v.fors_leaves, c.name);
      if (mode === 'regular') eql((digest.index & PRUNED_POSITION_BITS) === 0, true);
      randomizers += v.randomizer_counter + 1;
      const hashes = new Hashes(S);
      let signed = forsPublicKey(hashes, digest, c.signature);
      eql(bytesToHex(signed), v.fors_public_key, c.name);
      // Each layer: the recorded counter is the first that qualifies.
      let index = digest.index;
      for (const [layer, h] of [8, 8, 16].entries()) {
        const leaf = index % 2 ** h;
        const tree = Math.floor(index / 2 ** h);
        const used = readBe32(c.signature, WOTS_OFFSETS[layer]);
        eql(used, v.one_time_counters[layer], c.name);
        for (let ctr = 0; ctr <= used; ctr++) {
          digitHashes++;
          eql(digitsQualify(hashes.g(layer, tree, leaf, signed, ctr)), ctr === used);
        }
        signed = hexToBytes(v.layer_roots[layer]);
        index = tree;
      }
      eql(bytesToHex(c.publicKey.subarray(20)), v.layer_roots[2]);
      if (mode === 'regular') {
        const state = { mode, seed, prf, pkSeed: S, hashes } as KeyState;
        const omitted: string[] = [];
        let position = digest.index;
        for (const [layer, h] of [8, 8, 16].entries()) {
          position = Math.floor(position / 2 ** h);
          for (let level = [7, 7, 9][layer]; level < h; level++) {
            omitted.push(bytesToHex(omittedSibling(state, layer, position, level)));
            siblings++;
          }
        }
        eql(omitted, v.omitted_siblings, c.name);
      } else eql(v.omitted_siblings ?? [], []);
    }
    eql(
      { randomizers, digitHashes, siblings },
      { randomizers: 2911, digitHashes: 107657, siblings: 63 }
    );
  });

  should('compute F, H, T and G as the spec transcripts, with negative controls', () => {
    const S = new Uint8Array(20).fill(7);
    const V = new Uint8Array(20).fill(9);
    const W = new Uint8Array(20).fill(3);
    const hashes = new Hashes(S);
    const A = new Uint8Array(22);
    writeAddress(A, 0, 1, 5, 0, 3, 0, 0);
    // G: unpadded S | role-0 address (leaf, 0, 0) | V | counter, personalized ZPQWOTv1.
    const g = blake2s(concatBytes(S, A, V, Uint8Array.of(0, 1, 0, 2)), {
      personalization: PERS_WOT,
    });
    eql(hashes.g(1, 5, 3, V, 0x00010002), g);
    const padded = blake2s(concatBytes(S, new Uint8Array(44), A, V, Uint8Array.of(0, 1, 0, 2)), {
      personalization: PERS_WOT,
    });
    notDeepStrictEqual(padded, g);
    const inBand = blake2s(
      concatBytes(utf8ToBytes('ZPQWOTv1'), S, A, V, Uint8Array.of(0, 1, 0, 2))
    );
    notDeepStrictEqual(inBand, g);
    // F and H: S padded with 44 zeros, then address and nodes; first 20 bytes of BLAKE2s-256.
    writeAddress(A, 0, 1, 5, 2, 0, 4, 9);
    const f = blake2s(concatBytes(S, new Uint8Array(44), A, V)).slice(0, 20);
    eql(hashes.f(1, 5, 2, 0, 4, 9, V), f);
    notDeepStrictEqual(blake2s(concatBytes(S, new Uint8Array(44), A, V), { dkLen: 20 }), f);
    notDeepStrictEqual(blake2s(concatBytes(S, A, V)).slice(0, 20), f);
    const h = blake2s(concatBytes(S, new Uint8Array(44), A, V, W)).slice(0, 20);
    eql(hashes.h(1, 5, 2, 0, 4, 9, V, W), h);
    notDeepStrictEqual(hashes.h(1, 5, 2, 0, 4, 9, W, V), h);
    // T: S padded with 108 zeros, address (w0, 0, 0), nodes; first 20 bytes of BLAKE2b-512.
    const nodes = new Uint8Array(53 * 20).map((_, i) => i);
    writeAddress(A, 0, 2, 0, 1, 77, 0, 0);
    const t = blake2b(concatBytes(S, new Uint8Array(108), A, nodes)).slice(0, 20);
    eql(hashes.t(2, 0, 1, 77, nodes), t);
    // Scratch reuse after a long T must not leak into a short one.
    const roots = nodes.subarray(0, 18 * 20);
    writeAddress(A, 0, 0, 3, 4, 5, 0, 0);
    eql(
      hashes.t(0, 3, 4, 5, roots),
      blake2b(concatBytes(S, new Uint8Array(108), A, roots)).slice(0, 20)
    );
  });

  should('match one-shot BLAKE2s across interleaved F, H and G calls, seeds and destroy', () => {
    // Two instances take turns, so neither can lean on state the other left behind.
    const seeds = [1, 2].map((k) => new Uint8Array(20).map((_, i) => i * 13 + k));
    const instances = seeds.map((S) => new Hashes(S));
    const node = (i: number) => new Uint8Array(20).map((_, j) => (i * 31 + j * 7) & 0xff);
    const A = new Uint8Array(22);
    const G = (
      S: Uint8Array,
      layer: number,
      tree: number,
      leaf: number,
      V: Uint8Array,
      ctr: number
    ) => {
      writeAddress(A, 0, layer, tree, 0, leaf, 0, 0);
      const C = new Uint8Array(4);
      new DataView(C.buffer).setUint32(0, ctr);
      return blake2s(concatBytes(S, A, V, C), { personalization: PERS_WOT });
    };
    // F and H at address (1, 7, role 2, 3, 4, 5).
    const F = (S: Uint8Array, x: Uint8Array) => {
      writeAddress(A, 0, 1, 7, 2, 3, 4, 5);
      return blake2s(concatBytes(S, new Uint8Array(44), A, x)).slice(0, 20);
    };
    const H = (S: Uint8Array, l: Uint8Array, r: Uint8Array) => {
      writeAddress(A, 0, 1, 7, 2, 3, 4, 5);
      return blake2s(concatBytes(S, new Uint8Array(44), A, l, r)).slice(0, 20);
    };
    for (let round = 0; round < 2; round++) {
      // G splits the counter between its two blocks: vary both halves.
      for (const ctr of [0, 1, 0xfffe, 0xffff, 0x10000, 0x10001, 0xffffffff, 2]) {
        for (const [k, hashes] of instances.entries()) {
          const S = seeds[k];
          eql(hashes.g(1, 7, 3, node(1), ctr), G(S, 1, 7, 3, node(1), ctr), `counter ${ctr}`);
          eql(hashes.f(1, 7, 2, 3, 4, 5, node(ctr & 0xff)), F(S, node(ctr & 0xff)));
        }
      }
      for (const [k, hashes] of instances.entries()) {
        const S = seeds[k];
        // Another node, leaf, layer and tree.
        eql(hashes.g(1, 7, 3, node(2), 5), G(S, 1, 7, 3, node(2), 5));
        eql(hashes.g(1, 7, 4, node(2), 5), G(S, 1, 7, 4, node(2), 5));
        eql(hashes.g(2, 7, 4, node(2), 5), G(S, 2, 7, 4, node(2), 5));
        eql(hashes.g(2, 8, 4, node(2), 5), G(S, 2, 8, 4, node(2), 5));
        // H leaves a right node in the final block; the next F must not hash it.
        eql(hashes.h(1, 7, 2, 3, 4, 5, node(3), node(4)), H(S, node(3), node(4)));
        eql(hashes.f(1, 7, 2, 3, 4, 5, node(5)), F(S, node(5)));
        // The second round runs after destroy, which wipes the scratch but keeps the seed state.
        hashes.destroy();
      }
    }
  });

  should("hash M' with context and message split at every block boundary", () => {
    const pk = new Uint8Array(40).fill(1);
    const R = new Uint8Array(20).fill(2);
    for (const total of [0, 65, 66, 67, 101, 102, 103, 105, 106, 107, 193, 194, 195, 300]) {
      const all = new Uint8Array(total).map((_, i) => i * 31);
      const reference = (ctxLen: number) => {
        const I = blake2b(concatBytes(R, pk, Uint8Array.of(0, ctxLen), all), {
          personalization: PERS_MSG,
        });
        const D = blake2b(concatBytes(R, pk.subarray(0, 20), I), { personalization: PERS_DGS });
        return bits(D, 180, 32);
      };
      for (const ctxLen of [0, 1, Math.min(total, 255)]) {
        if (ctxLen > total) continue;
        const framed = { context: all.subarray(0, ctxLen), message: all.subarray(ctxLen) };
        eql(messageDigest(R, pk, framed).index, reference(ctxLen), `total ${total} ctx ${ctxLen}`);
      }
    }
  });
});

export {};
