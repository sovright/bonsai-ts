/**
 * Public-key recovery for FORS and WOTS+C, shared by verification and the signer's checks.
 *
 * Rust: `src/fors.rs` and `src/wots.rs` at
 * https://github.com/valargroup/bonsai/tree/b6ae0471b02d5ffef92ccbec01105f514ecc264c
 * @module
 */
import { digit, foldPath, type Hashes, type MessageDigest } from './_hash.ts';
import {
  FORS_HEIGHT,
  FORS_PROOF_BYTES,
  FORS_TREES,
  N,
  ROLE_FORS,
  ROLE_FORS_ROOTS,
  ROLE_WOTS_CHAIN,
  ROLE_WOTS_PK,
  WOTS_CHAINS,
  WOTS_COUNTER_BYTES,
  WOTS_MAX_DIGIT,
} from './_params.ts';

/**
 * Recovers the FORS public key from the 18 proofs at `sig[20..3980]`. FORS leaves are numbered
 * across all trees: tree t starts at leaf 1024 * t. Spec "FORS".
 */
export function forsPublicKey(hashes: Hashes, digest: MessageDigest, sig: Uint8Array): Uint8Array {
  const tree = digest.index >>> 8;
  const leaf = digest.index & 0xff;
  const roots = new Uint8Array(FORS_TREES * N);
  for (let t = 0; t < FORS_TREES; t++) {
    const start = N + t * FORS_PROOF_BYTES;
    const index = (t << FORS_HEIGHT) + digest.leaves[t];
    const secret = sig.subarray(start, start + N);
    const node = hashes.f(0, tree, ROLE_FORS, leaf, 0, index, secret);
    const path = sig.subarray(start + N, start + FORS_PROOF_BYTES);
    roots.set(foldPath(hashes, 0, tree, ROLE_FORS, leaf, node, index, path), t * N);
  }
  return hashes.t(0, tree, ROLE_FORS_ROOTS, leaf, roots);
}

/** Advances one chain value from step `from` to step `to`, exclusive. */
export function chain(
  hashes: Hashes,
  layer: number,
  tree: number,
  leaf: number,
  c: number,
  value: Uint8Array,
  from: number,
  to: number
): Uint8Array {
  for (let step = from; step < to; step++)
    value = hashes.f(layer, tree, ROLE_WOTS_CHAIN, leaf, c, step, value);
  return value;
}

/**
 * Walks each of the 53 chain values in a WOTS+C signature from its digit to step 7 and
 * compresses the endpoints into the one-time public key (a hypertree leaf). `wots` holds the
 * 4-byte counter followed by the chain values. Does not check the digits.
 */
export function wotsPublicKey(
  hashes: Hashes,
  layer: number,
  tree: number,
  leaf: number,
  g: Uint8Array,
  wots: Uint8Array
): Uint8Array {
  const endpoints = new Uint8Array(WOTS_CHAINS * N);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    const start = WOTS_COUNTER_BYTES + c * N;
    const value = wots.subarray(start, start + N);
    endpoints.set(chain(hashes, layer, tree, leaf, c, value, digit(g, c), WOTS_MAX_DIGIT), c * N);
  }
  return hashes.t(layer, tree, ROLE_WOTS_PK, leaf, endpoints);
}
