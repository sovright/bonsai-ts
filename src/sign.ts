/**
 * Bonsai `ZPQ-B2SB-160` key setup and deterministic signing, in regular and custody modes.
 *
 * Both modes give signatures that the same verifier accepts. Regular mode builds 512 top-tree
 * leaves and derives the rest, and allows 2^21 signatures. Custody builds the full 65,536-leaf top
 * tree (seconds to minutes in JS) and allows 2^28. **The library cannot enforce these budgets**:
 * the application must count signatures durably across every copy and restore of a key.
 *
 * `fromSeed` **wipes the caller's 40-byte secret in place** once it accepts the arguments. Pass
 * disposable bytes, and keep what you need to rederive the key (mode, K, S) somewhere safe.
 *
 * Specification and reference implementation, pinned:
 * https://github.com/valargroup/bonsai/tree/b6ae0471b02d5ffef92ccbec01105f514ecc264c
 *
 * Unaudited. Not hardened against side channels or fault injection.
 * @example
 * ```js
 * import { fromSeed } from 'bonsai-ts/sign.js';
 * import { verify } from 'bonsai-ts/verify.js';
 * import { randomBytes } from '@noble/hashes/utils.js';
 * const secret = randomBytes(40); // K: Bonsai only. fromSeed wipes it.
 * const publicSeed = randomBytes(20); // S: fresh per key
 * const key = fromSeed('regular', secret, publicSeed);
 * const publicKey = key.publicKey();
 * const msg = new TextEncoder().encode('hello');
 * const context = new Uint8Array(0);
 * const sig = key.sign(msg, context);
 * verify(sig, msg, publicKey, context); // true
 * key.destroy();
 * ```
 * @module
 */
import { blake2b } from '@noble/hashes/blake2.js';
import { clean } from '@noble/hashes/utils.js';
import {
  be32,
  digit,
  digitsQualify,
  equalBytes,
  type Framed,
  Hashes,
  messageDigest,
  type MessageDigest,
  overlaps,
  view,
} from './_hash.ts';
import {
  buildTree,
  deriveSecrets,
  type KeyMode,
  type KeyState,
  type Levels,
  secretChain,
  siblingPath,
  treeRoot,
  wipeLevels,
} from './_key.ts';
import {
  FORS_HEIGHT,
  FORS_TREES,
  HEIGHTS,
  LAYERS,
  MAX_CONTEXT_BYTES,
  N,
  PERS_RND,
  PRUNED_POSITION_BITS,
  PUBLIC_KEY_BYTES,
  ROLE_FORS,
  ROLE_FORS_ROOTS,
  ROLE_FORS_SECRET,
  SECRET_BYTES,
  SIGNATURE_BYTES,
  TOP_LAYER,
  WOTS_CHAINS,
} from './_params.ts';
import { isCanonical } from './verify.ts';

export type { KeyMode } from './_key.ts';
export { PUBLIC_KEY_BYTES, SECRET_BYTES, SIGNATURE_BYTES } from './_params.ts';
/** Length of the public seed S. */
export const PUBLIC_SEED_BYTES = 20;

/** A prepared Bonsai signing key. Its secrets are closure-private. */
export type SigningKey = {
  /** The mode the key was prepared in. Keep it with the recovery data: it changes the key. */
  readonly mode: KeyMode;
  /** A fresh copy of the 40-byte public key: S, then the hypertree root. */
  publicKey(): Uint8Array<ArrayBuffer>;
  /**
   * Signs the exact `message` bytes under `context` (0..255 bytes; empty for none). Returns a
   * fresh 7,812-byte signature. Deterministic: the same key, message and context give the same
   * bytes. Counts against the key's lifetime budget, which the caller must enforce.
   * @throws TypeError for non-byte arguments, RangeError for a context over 255 bytes, Error if
   *   the key is destroyed, busy, or failed a self-check (the key is then destroyed).
   */
  sign(message: Uint8Array, context: Uint8Array): Uint8Array<ArrayBuffer>;
  /** Wipes the seeds and the prepared top tree. Safe to call more than once. */
  destroy(): void;
};

const MODES: readonly string[] = ['regular', 'custody'];

/**
 * Prepares a signing key from the 40-byte secret K and the 20-byte public seed S.
 *
 * Generate K and S with a CSPRNG (or a Bonsai-specific keyed derivation path), use K only for
 * Bonsai, and pick a fresh S per key, mode and revision. On restore, compare the rebuilt public
 * key with the one you expect.
 *
 * Once the arguments are accepted, K is wiped in place, including when setup throws. A rejected
 * call leaves both inputs untouched.
 * @throws TypeError for a bad mode, a missing or extra argument, or a non-byte value;
 *   RangeError for wrong lengths or overlapping K and S.
 */
export function fromSeed(mode: KeyMode, secret: Uint8Array, publicSeed: Uint8Array): SigningKey {
  if (arguments.length !== 3) throw new TypeError('expected (mode, secret, publicSeed)');
  if (typeof mode !== 'string' || !MODES.includes(mode))
    throw new TypeError('mode must be "regular" or "custody"');
  const k = view(secret, 'secret');
  const s = view(publicSeed, 'publicSeed');
  if (k.length !== SECRET_BYTES) throw new RangeError(`secret must be ${SECRET_BYTES} bytes`);
  if (s.length !== PUBLIC_SEED_BYTES)
    throw new RangeError(`publicSeed must be ${PUBLIC_SEED_BYTES} bytes`);
  if (overlaps(k, s)) throw new RangeError('secret and publicSeed must not overlap');

  // Accepted: from here on K is consumed, whatever happens.
  let seed: Uint8Array | undefined;
  let prf: Uint8Array | undefined;
  let hashes: Hashes | undefined;
  let top: Levels | undefined;
  const pkSeed = new Uint8Array(PUBLIC_SEED_BYTES);
  try {
    pkSeed.set(s);
    [seed, prf] = deriveSecrets(k, mode);
  } finally {
    clean(k);
  }
  try {
    hashes = new Hashes(pkSeed);
    const state: KeyState = Object.freeze({ mode, seed: seed!, prf: prf!, pkSeed, hashes });
    top = buildTree(state, TOP_LAYER, 0);
    const pk = new Uint8Array(PUBLIC_KEY_BYTES);
    pk.set(pkSeed);
    pk.set(treeRoot(top), N);
    return handle(state, top, pk);
  } catch (error) {
    if (seed) clean(seed);
    if (prf) clean(prf);
    if (top) wipeLevels(top);
    hashes?.destroy();
    throw error;
  }
}

function handle(state: KeyState, top: Levels, pk: Uint8Array): SigningKey {
  let destroyed = false;
  let busy = false;
  const destroy = () => {
    if (destroyed) return;
    destroyed = true;
    clean(state.seed, state.prf);
    wipeLevels(top);
    state.hashes.destroy();
  };
  const ready = () => {
    if (destroyed) throw new Error('signing key was destroyed');
    if (busy) throw new Error('signing key is busy');
  };
  return Object.freeze({
    mode: state.mode,
    publicKey(): Uint8Array<ArrayBuffer> {
      ready();
      return Uint8Array.from(pk);
    },
    sign(message: Uint8Array, context: Uint8Array): Uint8Array<ArrayBuffer> {
      if (arguments.length !== 2) throw new TypeError('expected (message, context)');
      ready();
      const msg = view(message, 'message');
      const ctx = view(context, 'context');
      if (ctx.length > MAX_CONTEXT_BYTES)
        throw new RangeError(`context must be at most ${MAX_CONTEXT_BYTES} bytes`);
      busy = true;
      let first: Uint8Array | undefined;
      let second: Uint8Array | undefined;
      let framed: Framed | undefined;
      let shadow: KeyState | undefined;
      try {
        // Snapshot the caller's bytes so both passes and the check read the same input.
        framed = { context: Uint8Array.from(ctx), message: Uint8Array.from(msg) };
        // The second pass runs on its own copies of the seeds and its own hash scratch, so a
        // fault in one pass's working state cannot make both candidates wrong in the same way.
        shadow = Object.freeze({
          mode: state.mode,
          seed: Uint8Array.from(state.seed),
          prf: Uint8Array.from(state.prf),
          pkSeed: state.pkSeed,
          hashes: new Hashes(state.pkSeed),
        });
        first = candidate(state, top, pk, framed);
        second = candidate(shadow, top, pk, framed);
        const consistent = equalBytes(first, second);
        if (!consistent || !isCanonical(first, framed.message, pk, framed.context)) {
          destroy();
          throw new Error('signature self-check failed: key destroyed');
        }
        return Uint8Array.from(first);
      } finally {
        if (first) clean(first);
        if (second) clean(second);
        if (framed) clean(framed.context, framed.message);
        if (shadow) {
          clean(shadow.seed, shadow.prf);
          shadow.hashes.destroy();
        }
        // Hash scratch last held secret-derived inputs; the handle keeps no copy between calls.
        state.hashes.destroy();
        busy = false;
      }
    },
    destroy,
  });
}

/** Appends a field and returns the new cursor. Never writes past the end. */
function append(out: Uint8Array, pos: number, field: Uint8Array): number {
  const end = pos + field.length;
  if (end > out.length) throw new Error('signature field exceeds the remaining space');
  out.set(field, pos);
  return end;
}

/**
 * Computes one complete signature. Private: the caller checks it before release. On any throw
 * the partial buffer is wiped.
 */
function candidate(state: KeyState, top: Levels, pk: Uint8Array, framed: Framed): Uint8Array {
  const out = new Uint8Array(SIGNATURE_BYTES);
  try {
    const { randomizer, digest } = chooseRandomizer(state, pk, framed);
    let pos = append(out, 0, randomizer);
    const fors = forsSign(state, digest, out, pos);
    pos = fors.pos;
    let signed = fors.publicKey;
    let index = digest.index;
    for (let layer = 0; layer < LAYERS; layer++) {
      const height = HEIGHTS[layer];
      const leaf = index & ((1 << height) - 1);
      const tree = index >>> height;
      pos = wotsSign(state, layer, tree, leaf, signed, out, pos);
      const levels = layer === TOP_LAYER ? top : buildTree(state, layer, tree);
      pos = append(out, pos, siblingPath(levels, leaf));
      signed = Uint8Array.from(treeRoot(levels));
      if (levels !== top) wipeLevels(levels);
      index = tree;
    }
    if (pos !== SIGNATURE_BYTES) throw new Error('incomplete signature');
    return out;
  } catch (error) {
    clean(out);
    throw error;
  }
}

/**
 * Tries randomizer counters from 0 upward. R = first 20 bytes of BLAKE2b-512 keyed by SK.prf,
 * personalized `ZPQRNDv1`, over S | M' | u32 counter. Custody takes counter 0. Regular takes the
 * first R whose position J has every pruned bit clear, so it lands in the live part of each tree.
 */
function chooseRandomizer(
  state: KeyState,
  pk: Uint8Array,
  framed: Framed
): { randomizer: Uint8Array; digest: MessageDigest } {
  const prefix = blake2b
    .create({ key: state.prf, personalization: PERS_RND })
    .update(state.pkSeed)
    .update(Uint8Array.of(0, framed.context.length))
    .update(framed.context)
    .update(framed.message);
  const counter = new Uint8Array(4);
  try {
    for (let c = 0; c <= 0xffffffff; c++) {
      be32(counter, 0, c);
      const attempt = prefix.clone();
      let tag: Uint8Array | undefined;
      try {
        tag = attempt.update(counter).digest();
      } finally {
        attempt.destroy();
      }
      const randomizer = tag.slice(0, N);
      clean(tag);
      const digest = messageDigest(randomizer, pk, framed);
      if (state.mode === 'custody' || (digest.index & PRUNED_POSITION_BITS) === 0)
        return { randomizer, digest };
    }
  } finally {
    prefix.destroy();
  }
  throw new Error('randomizer counter exhausted');
}

/**
 * Writes the 18 FORS proofs and returns the FORS public key. Each 1,024-leaf tree is built one
 * leaf at a time, holding one waiting left node per height (Rust `fors_tree`).
 */
function forsSign(
  state: KeyState,
  digest: MessageDigest,
  out: Uint8Array,
  pos: number
): { pos: number; publicKey: Uint8Array } {
  const { hashes, seed } = state;
  const tree = digest.index >>> 8;
  const leafJ = digest.index & 0xff;
  const roots = new Uint8Array(FORS_TREES * N);
  const path = new Uint8Array(FORS_HEIGHT * N);
  const waiting = new Uint8Array(FORS_HEIGHT * N);
  const secret = (global: number) => hashes.f(0, tree, ROLE_FORS_SECRET, leafJ, 0, global, seed);
  try {
    for (let t = 0; t < FORS_TREES; t++) {
      const first = t << FORS_HEIGHT;
      const chosen = digest.leaves[t];
      let root: Uint8Array | undefined;
      for (let leaf = 0; leaf < 1 << FORS_HEIGHT; leaf++) {
        const sk = secret(first + leaf);
        let node = hashes.f(0, tree, ROLE_FORS, leafJ, 0, first + leaf, sk);
        clean(sk);
        let height = 0;
        let index = leaf;
        for (;;) {
          if (height === FORS_HEIGHT) {
            root = node;
            break;
          }
          if (index === ((chosen >>> height) ^ 1)) path.set(node, height * N);
          if ((index & 1) === 0) {
            waiting.set(node, height * N);
            break;
          }
          index >>>= 1;
          height++;
          const left = waiting.subarray((height - 1) * N, height * N);
          node = hashes.h(
            0,
            tree,
            ROLE_FORS,
            leafJ,
            height,
            (first >>> height) + index,
            left,
            node
          );
        }
      }
      const sk = secret(first + chosen);
      pos = append(out, pos, sk);
      clean(sk);
      pos = append(out, pos, path);
      roots.set(root!, t * N);
    }
    return { pos, publicKey: hashes.t(0, tree, ROLE_FORS_ROOTS, leafJ, roots) };
  } finally {
    clean(path, waiting);
  }
}

/**
 * Writes the WOTS+C signature of `signed` at (layer, tree, leaf): the smallest counter whose
 * digest has the leading bit clear and digits adding up to 232, then each chain advanced from its
 * secret by its digit. Always the smallest counter: two counters for one key would release two
 * digit sets.
 */
function wotsSign(
  state: KeyState,
  layer: number,
  tree: number,
  leaf: number,
  signed: Uint8Array,
  out: Uint8Array,
  pos: number
): number {
  for (let c = 0; c <= 0xffffffff; c++) {
    const g = state.hashes.g(layer, tree, leaf, signed, c);
    if (!digitsQualify(g)) continue;
    const counter = new Uint8Array(4);
    be32(counter, 0, c);
    pos = append(out, pos, counter);
    for (let chain = 0; chain < WOTS_CHAINS; chain++) {
      const value = secretChain(state, layer, tree, leaf, chain, digit(g, chain));
      pos = append(out, pos, value);
      clean(value);
    }
    return pos;
  }
  throw new Error('one-time counter exhausted');
}
