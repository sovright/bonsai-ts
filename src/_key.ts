/**
 * Signing-only key material: seed derivation, Merkle tree construction and derived (omitted)
 * siblings. Nothing here is reachable from `verify.js`.
 *
 * Spec "Key generation": https://github.com/valargroup/bonsai/blob/b6ae0471b02d5ffef92ccbec01105f514ecc264c/docs/spec.md
 * Rust: `src/sign.rs` and `src/backend.rs` at the same commit.
 * @module
 */
import { blake2b } from '@noble/hashes/blake2.js';
import { clean } from '@noble/hashes/utils.js';
import { type Hashes, writeAddress } from './_hash.ts';
import {
  HEIGHTS,
  LIVE_HEIGHTS,
  N,
  parameterBlock,
  PERS_PRN,
  ROLE_TREE,
  ROLE_WOTS_CHAIN,
  ROLE_WOTS_PK,
  ROLE_WOTS_SECRET,
  WOTS_CHAINS,
  WOTS_MAX_DIGIT,
} from './_params.ts';

export type KeyMode = 'regular' | 'custody';
export const MODE_BYTE: Record<KeyMode, number> = Object.freeze({ regular: 0, custody: 1 });

/**
 * SK.seed (role 0) and SK.prf (role 1): the first 20 bytes of BLAKE2b-512 keyed by all 40
 * bytes of K, over the mode byte, the role byte and BLAKE2b-512(P).
 */
export function deriveSecrets(secret: Uint8Array, mode: KeyMode): [Uint8Array, Uint8Array] {
  const params = blake2b(parameterBlock());
  const derive = (role: number) => {
    const input = new Uint8Array(2 + params.length);
    input[0] = MODE_BYTE[mode];
    input[1] = role;
    input.set(params, 2);
    const tag = blake2b(input, { key: secret });
    const out = tag.slice(0, N);
    clean(tag);
    return out;
  };
  return [derive(0), derive(1)];
}

/** Key state the tree builders need. Closure-private inside a signing key. */
export type KeyState = {
  readonly mode: KeyMode;
  readonly seed: Uint8Array; // SK.seed
  readonly prf: Uint8Array; // SK.prf
  readonly pkSeed: Uint8Array; // S
  readonly hashes: Hashes;
};

/** Chain `c` of the one-time key at (layer, tree, leaf), from its secret to step `to`. */
export function secretChain(
  k: KeyState,
  layer: number,
  tree: number,
  leaf: number,
  c: number,
  to: number
): Uint8Array {
  let value = k.hashes.f(layer, tree, ROLE_WOTS_SECRET, leaf, c, 0, k.seed);
  for (let step = 0; step < to; step++) {
    const next = k.hashes.f(layer, tree, ROLE_WOTS_CHAIN, leaf, c, step, value);
    clean(value);
    value = next;
  }
  return value;
}

/** The one-time public key (hypertree leaf) at (layer, tree, leaf). */
export function wotsLeaf(k: KeyState, layer: number, tree: number, leaf: number): Uint8Array {
  const endpoints = new Uint8Array(WOTS_CHAINS * N);
  for (let c = 0; c < WOTS_CHAINS; c++) {
    const end = secretChain(k, layer, tree, leaf, c, WOTS_MAX_DIGIT);
    endpoints.set(end, c * N);
  }
  return k.hashes.t(layer, tree, ROLE_WOTS_PK, leaf, endpoints);
}

/**
 * A derived right sibling at height h: BLAKE2b-512 keyed by SK.prf, personalized `ZPQPRNv1`,
 * over S and the role-2 address (0, h, 1). Regular keys build only the live part of each tree.
 */
export function omittedSibling(k: KeyState, layer: number, tree: number, h: number): Uint8Array {
  const input = new Uint8Array(N + 22);
  input.set(k.pkSeed);
  writeAddress(input, N, layer, tree, ROLE_TREE, 0, h, 1);
  const tag = blake2b(input, { key: k.prf, personalization: PERS_PRN });
  const out = tag.slice(0, N);
  clean(tag);
  return out;
}

/** Every level of one tree, leaves first, each packed into one array of 20-byte nodes. */
export type Levels = Uint8Array[];

/**
 * Builds a hypertree tree. Custody builds every leaf. Regular builds 2^live leaves, then at each
 * missing height h appends the derived sibling (0, h, 1) and hashes the parent at (0, h+1, 0).
 * Regular positions always fall in the live part, so a path never needs a missing left node.
 */
export function buildTree(k: KeyState, layer: number, tree: number): Levels {
  const full = HEIGHTS[layer];
  const live = k.mode === 'custody' ? full : LIVE_HEIGHTS[layer];
  const count = 1 << live;
  const leaves = new Uint8Array(count * N);
  for (let leaf = 0; leaf < count; leaf++) leaves.set(wotsLeaf(k, layer, tree, leaf), leaf * N);
  const levels: Levels = [leaves];
  for (let h = 1; h <= live; h++) {
    const below = levels[h - 1];
    const parents = new Uint8Array(below.length / 2);
    for (let i = 0; i < parents.length / N; i++) {
      const left = below.subarray(2 * i * N, (2 * i + 1) * N);
      const right = below.subarray((2 * i + 1) * N, (2 * i + 2) * N);
      parents.set(k.hashes.h(layer, tree, ROLE_TREE, 0, h, i, left, right), i * N);
    }
    levels.push(parents);
  }
  for (let h = live; h < full; h++) {
    const left = levels[h];
    const pair = new Uint8Array(2 * N);
    pair.set(left);
    pair.set(omittedSibling(k, layer, tree, h), N);
    levels[h] = pair;
    levels.push(k.hashes.h(layer, tree, ROLE_TREE, 0, h + 1, 0, left, pair.subarray(N)));
  }
  return levels;
}

export function treeRoot(levels: Levels): Uint8Array {
  return levels[levels.length - 1];
}

/** The sibling of `leaf` and of each ancestor below the root, lowest first, packed. */
export function siblingPath(levels: Levels, leaf: number): Uint8Array {
  const height = levels.length - 1;
  const out = new Uint8Array(height * N);
  for (let h = 0; h < height; h++) {
    const i = (leaf >>> h) ^ 1;
    out.set(levels[h].subarray(i * N, (i + 1) * N), h * N);
  }
  return out;
}

export function wipeLevels(levels: Levels): void {
  for (const level of levels) clean(level);
}
