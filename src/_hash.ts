/**
 * Byte views, addresses and the BLAKE2 transcripts of Bonsai.
 *
 * Spec: "Hash functions" and "Addresses" in
 * https://github.com/valargroup/bonsai/blob/b6ae0471b02d5ffef92ccbec01105f514ecc264c/docs/spec.md
 * Rust: `src/hash.rs` at the same commit.
 *
 * Every 20-byte output is the first 20 bytes of the full BLAKE2 digest. Asking BLAKE2 for a
 * 20-byte digest (`dkLen: 20`) changes the parameter block and gives different bytes.
 * @module
 */
import { _BLAKE2s, blake2b } from '@noble/hashes/blake2.js';
import { clean } from '@noble/hashes/utils.js';
import {
  FORS_HEIGHT,
  FORS_TREES,
  N,
  PERS_DGS,
  PERS_MSG,
  PERS_WOT,
  ROLE_WOTS_CHAIN,
  WOTS_CHAINS,
  WOTS_DIGIT_BITS,
  WOTS_DIGIT_SUM,
} from './_params.ts';

// Intrinsic typed-array accessors. Calling them directly reads the real backing store and range
// even when a subclass or the instance overrides `buffer`, `byteOffset`, `length` or `subarray`.
const TypedArray = Object.getPrototypeOf(Uint8Array.prototype);
const intrinsic = (name: PropertyKey) => Object.getOwnPropertyDescriptor(TypedArray, name)!.get!;
const getTag = /* @__PURE__ */ intrinsic(Symbol.toStringTag);
const getBuffer = /* @__PURE__ */ intrinsic('buffer');
const getOffset = /* @__PURE__ */ intrinsic('byteOffset');
const getLength = /* @__PURE__ */ intrinsic('byteLength');
const abDesc = (name: string) => Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, name);
const getAbLength = /* @__PURE__ */ abDesc('byteLength')!.get!;
const getDetached = /* @__PURE__ */ abDesc('detached')?.get;
const getResizable = /* @__PURE__ */ abDesc('resizable')?.get;

/**
 * Validates a caller's byte view and returns a plain `Uint8Array` over the same bytes.
 * Accepts Buffer, unaligned views and views from other realms. Throws `TypeError` for anything
 * that is not a Uint8Array, and for detached, shared or resizable backing storage. Never
 * coerces strings, arrays or hex.
 */
export function view(value: unknown, title: string): Uint8Array<ArrayBuffer> {
  if (getTag.call(value) !== 'Uint8Array') throw new TypeError(`${title} must be a Uint8Array`);
  const buffer = getBuffer.call(value) as ArrayBuffer;
  try {
    // Throws on a SharedArrayBuffer, from any realm.
    getAbLength.call(buffer);
  } catch {
    throw new TypeError(`${title} must not use shared memory`);
  }
  if (getDetached && getDetached.call(buffer)) throw new TypeError(`${title} is detached`);
  if (getResizable && getResizable.call(buffer))
    throw new TypeError(`${title} must not use a resizable buffer`);
  return new Uint8Array(buffer, getOffset.call(value), getLength.call(value));
}

/** Whether two plain views share any byte of the same backing buffer. */
export function overlaps(a: Uint8Array, b: Uint8Array): boolean {
  if (a.buffer !== b.buffer) return false;
  return a.byteOffset < b.byteOffset + b.length && b.byteOffset < a.byteOffset + a.length;
}

/** Fixed-length comparison that combines every difference before deciding. */
export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/**
 * Reads `count` (at most 32) bits starting at bit `start`, most significant bit first. Uses
 * arithmetic instead of shifts so a 32-bit result stays unsigned.
 */
export function bits(data: Uint8Array, start: number, count: number): number {
  let value = 0;
  for (let bit = start; bit < start + count; bit++)
    value = value * 2 + ((data[bit >>> 3] >>> (7 - (bit & 7))) & 1);
  return value;
}

/**
 * Writes the 22-byte address at `pos`: layer, 64-bit big-endian tree, role, three 32-bit
 * big-endian words. Every byte is written, so reused scratch never leaks a stale word.
 */
export function writeAddress(
  out: Uint8Array,
  pos: number,
  layer: number,
  tree: number,
  role: number,
  w0: number,
  w1: number,
  w2: number
): void {
  out[pos] = layer;
  // Trees here are below 2^24, so the high 32 bits of the 64-bit field are zero.
  out[pos + 1] = out[pos + 2] = out[pos + 3] = out[pos + 4] = 0;
  be32(out, pos + 5, tree);
  out[pos + 9] = role;
  be32(out, pos + 10, w0);
  be32(out, pos + 14, w1);
  be32(out, pos + 18, w2);
}

/** Writes an unsigned 32-bit big-endian integer. */
export function be32(out: Uint8Array, pos: number, x: number): void {
  out[pos] = x >>> 24;
  out[pos + 1] = x >>> 16;
  out[pos + 2] = x >>> 8;
  out[pos + 3] = x;
}

/** Reads an unsigned 32-bit big-endian integer. */
export function readBe32(data: Uint8Array, pos: number): number {
  return ((data[pos] << 24) | (data[pos + 1] << 16) | (data[pos + 2] << 8) | data[pos + 3]) >>> 0;
}

/** Counts every tweakable hash call, for the cost tests. Off unless a test turns it on. */
export const COUNTERS: { on: boolean; f: number; h: number; t: number; g: number; d: number } = {
  on: false,
  f: 0,
  h: 0,
  t: 0,
  g: 0,
  d: 0,
};

/** What noble's BLAKE2s compression reads and updates: the input length so far and h[0..7]. */
type Blake2sState = { length: number; S: Int32Array };

/**
 * noble's BLAKE2s compression function, read from its prototype once, as noble's own one-shot
 * `blake2s` does. It compresses one block of 16 words into `state.S`, with `state.length` counting
 * the input so far, this block included. It is the only noble internal used here: the exact 2.5.0
 * pin holds it fixed, and a test compares each hash shape with the public `blake2s`.
 */
const compress = /* @__PURE__ */ Function.prototype.call.bind(
  Object.getOwnPropertyDescriptor(_BLAKE2s.prototype, 'compress')!.value
) as (state: Blake2sState, block: Int32Array, offset: number, isLast: boolean) => void;

/** Reads a little-endian 32-bit word as a signed integer, for an Int32Array. */
function readLe32(data: Uint8Array, pos: number): number {
  return data[pos] | (data[pos + 1] << 8) | (data[pos + 2] << 16) | (data[pos + 3] << 24);
}

/** Reads 64 bytes as the 16 little-endian words of a BLAKE2s block. */
function loadBlock(bytes: Uint8Array, words: Int32Array): void {
  for (let i = 0; i < 16; i++) words[i] = readLe32(bytes, 4 * i);
}

/**
 * The starting state of unkeyed BLAKE2s-256 (RFC 7693): the IV xored with the parameter block,
 * whose first word is 0x01010020 (32-byte digest, fanout and depth 1) and whose last two words
 * hold the personalization.
 */
function startState(personalization?: Uint8Array): Int32Array {
  const h = Int32Array.of(
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19
  );
  h[0] ^= 0x01010020;
  if (personalization) {
    h[6] ^= readLe32(personalization, 0);
    h[7] ^= readLe32(personalization, 4);
  }
  return h;
}

/**
 * The tweakable hashes of one public seed S.
 *
 * - F and H: BLAKE2s-256 over S, 44 zero bytes, the address and one or two nodes.
 * - T: BLAKE2b-512 over S, 108 zero bytes, the address and 18 or 53 nodes.
 * - G (WOTS+C digits): BLAKE2s-256 personalized `ZPQWOTv1` over the unpadded S, a role-0
 *   address, the signed node and a 32-bit counter.
 *
 * Every F and H input starts with the same block, S and 44 zeros. As in the Rust reference, that
 * block is compressed once per seed, and each F or H compresses only its final block. G compresses
 * both of its blocks on every call. The BLAKE2s states and scratch buffers belong to this instance
 * alone, so the signer's two passes share none of them, and every call is synchronous.
 */
export class Hashes {
  readonly seed: Uint8Array;
  private readonly state: Blake2sState = { length: 0, S: new Int32Array(8) };
  private readonly seeded: Int32Array; // state after S | 44 zeros, public
  private readonly digitsStart: Int32Array = startState(PERS_WOT); // public
  private readonly last = new Uint8Array(64); // A | left | right, or the low two counter bytes
  // Off-heap, like noble's own block buffers, so compress() always sees one kind of array.
  private readonly words = new Int32Array(new ArrayBuffer(64));
  private readonly long: Uint8Array; // S | 108 zeros | A | up to 53 nodes
  private readonly digits = new Uint8Array(64); // S | A | V | high two counter bytes

  constructor(seed: Uint8Array) {
    this.seed = Uint8Array.from(seed);
    const first = new Uint8Array(64);
    first.set(seed);
    this.absorb(startState(), first);
    this.seeded = this.state.S.slice();
    this.long = new Uint8Array(128 + 22 + WOTS_CHAINS * N);
    this.long.set(seed);
    this.digits.set(seed);
  }

  /** Starts from `start` and compresses `block` as the first 64 bytes of a longer input. */
  private absorb(start: Int32Array, block: Uint8Array): void {
    loadBlock(block, this.words);
    this.state.S.set(start);
    this.state.length = 64;
    compress(this.state, this.words, 0, false);
  }

  /** Compresses `last` as the final block of a `bytes`-byte input; returns `outLen` bytes. */
  private finish(bytes: number, outLen: number): Uint8Array {
    loadBlock(this.last, this.words);
    this.state.length = bytes;
    compress(this.state, this.words, 0, true);
    const h = this.state.S;
    const out = new Uint8Array(outLen);
    for (let i = 0; i < outLen; i++) out[i] = h[i >>> 2] >>> ((i & 3) << 3);
    return out;
  }

  /** F: one node at an address. */
  f(
    layer: number,
    tree: number,
    role: number,
    w0: number,
    w1: number,
    w2: number,
    x: Uint8Array
  ): Uint8Array {
    if (COUNTERS.on) COUNTERS.f++;
    const m = this.last;
    writeAddress(m, 0, layer, tree, role, w0, w1, w2);
    m.set(x, 22);
    m.fill(0, 42);
    this.state.S.set(this.seeded);
    return this.finish(64 + 42, N);
  }

  /** H: two nodes, left then right, at an address. */
  h(
    layer: number,
    tree: number,
    role: number,
    w0: number,
    w1: number,
    w2: number,
    left: Uint8Array,
    right: Uint8Array
  ): Uint8Array {
    if (COUNTERS.on) COUNTERS.h++;
    const m = this.last;
    writeAddress(m, 0, layer, tree, role, w0, w1, w2);
    m.set(left, 22);
    m.set(right, 42);
    m.fill(0, 62);
    this.state.S.set(this.seeded);
    return this.finish(64 + 62, N);
  }

  /** T: compresses packed nodes (18 FORS roots or 53 WOTS endpoints) at an address. */
  t(layer: number, tree: number, role: number, w0: number, nodes: Uint8Array): Uint8Array {
    if (COUNTERS.on) COUNTERS.t++;
    const m = this.long;
    writeAddress(m, 128, layer, tree, role, w0, 0, 0);
    m.set(nodes, 150);
    const out = first20(blake2b(m.subarray(0, 150 + nodes.length)));
    clean(m.subarray(150));
    return out;
  }

  /**
   * G: the WOTS+C digit hash of a signed node and a counter. Returns the full 32-byte digest.
   * Its first bit must be zero, and the next 159 bits are 53 digits.
   */
  g(layer: number, tree: number, leaf: number, signed: Uint8Array, counter: number): Uint8Array {
    if (COUNTERS.on) COUNTERS.g++;
    const m = this.digits;
    writeAddress(m, N, layer, tree, ROLE_WOTS_CHAIN, leaf, 0, 0);
    m.set(signed, 42);
    m[62] = counter >>> 24;
    m[63] = counter >>> 16;
    this.absorb(this.digitsStart, m);
    const last = this.last;
    last.fill(0);
    last[0] = counter >>> 8;
    last[1] = counter;
    return this.finish(64 + 2, 32);
  }

  /**
   * Clears the scratch buffers, which hold secret-derived inputs and outputs while signing. The
   * seed and the starting states are public.
   */
  destroy(): void {
    clean(this.last, this.words, this.state.S, this.long.subarray(128), this.digits.subarray(N));
  }
}

function first20(digest: Uint8Array): Uint8Array {
  const out = digest.slice(0, N);
  clean(digest);
  return out;
}

/** Whether a G digest qualifies: leading bit clear and the 53 digits adding up to 232. */
export function digitsQualify(g: Uint8Array): boolean {
  if (g[0] & 0x80) return false;
  return digitSum(g) === WOTS_DIGIT_SUM;
}

export function digitSum(g: Uint8Array): number {
  let sum = 0;
  for (let c = 0; c < WOTS_CHAINS; c++) sum += bits(g, 1 + c * WOTS_DIGIT_BITS, WOTS_DIGIT_BITS);
  return sum;
}

/** The digit of chain `c` in a G digest. */
export function digit(g: Uint8Array, c: number): number {
  return bits(g, 1 + c * WOTS_DIGIT_BITS, WOTS_DIGIT_BITS);
}

/** The message M' = 00 | u8(len ctx) | ctx | message, fed to a hash in parts. */
export type Framed = { context: Uint8Array; message: Uint8Array };

/** What the message digest D selects: one leaf per FORS tree and the 32-bit position J. */
export type MessageDigest = { leaves: number[]; index: number };

/**
 * The two-stage message digest. I = BLAKE2b-512(MSG; R | PK | M'), then
 * D = BLAKE2b-512(DGS; R | S | I). Bits 0..179 of D are 18 ten-bit FORS leaves, MSB first, and
 * bits 180..211 are J. The remaining bits are unused: this profile has no grinding.
 */
export function messageDigest(
  randomizer: Uint8Array,
  publicKey: Uint8Array,
  framed: Framed
): MessageDigest {
  if (COUNTERS.on) COUNTERS.d++;
  const inner = blake2b
    .create({ personalization: PERS_MSG })
    .update(randomizer)
    .update(publicKey)
    .update(Uint8Array.of(0, framed.context.length))
    .update(framed.context)
    .update(framed.message)
    .digest();
  const d = blake2b
    .create({ personalization: PERS_DGS })
    .update(randomizer)
    .update(publicKey.subarray(0, N))
    .update(inner)
    .digest();
  const leaves = new Array<number>(FORS_TREES);
  for (let t = 0; t < FORS_TREES; t++) leaves[t] = bits(d, t * FORS_HEIGHT, FORS_HEIGHT);
  const index = bits(d, FORS_TREES * FORS_HEIGHT, 32);
  clean(inner, d);
  return { leaves, index };
}

/**
 * Folds a sibling path (lowest first) into a Merkle root. `at(height, index)` gives the address
 * words of the parent at that height. The low bit of the index orders each pair.
 */
export function foldPath(
  hashes: Hashes,
  layer: number,
  tree: number,
  role: number,
  leafWord: number,
  node: Uint8Array,
  index: number,
  path: Uint8Array
): Uint8Array {
  const height = path.length / N;
  for (let h = 1; h <= height; h++) {
    const sibling = path.subarray((h - 1) * N, h * N);
    const odd = index & 1;
    index = index >>> 1;
    node = odd
      ? hashes.h(layer, tree, role, leafWord, h, index, sibling, node)
      : hashes.h(layer, tree, role, leafWord, h, index, node, sibling);
  }
  return node;
}
