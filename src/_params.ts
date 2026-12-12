/**
 * Parameters of the Bonsai `ZPQ-B2SB-160` profile.
 *
 * Every size here is fixed by the specification at
 * https://github.com/valargroup/bonsai/blob/b6ae0471b02d5ffef92ccbec01105f514ecc264c/docs/spec.md
 * and the Rust reference `src/params.rs` at the same commit. No version byte is on the wire, so
 * a change to any value is a different, incompatible scheme.
 * @module
 */

/** Node size in bytes: every hash output used as a tree node is truncated to 20 bytes. */
export const N = 20;
/** FORS: 18 trees of height 10, one revealed leaf per tree. */
export const FORS_TREES = 18;
export const FORS_HEIGHT = 10;
/** Hypertree layer heights, bottom first. They add up to the 32-bit position J. */
export const HEIGHTS: readonly number[] = Object.freeze([8, 8, 16]);
export const LAYERS = 3;
export const TOP_LAYER = 2;
/** Live (fully built) heights per layer in regular mode. Above them each right sibling is derived. */
export const LIVE_HEIGHTS: readonly number[] = Object.freeze([7, 7, 9]);
/**
 * Position bits that must be zero for a regular key: bit `live..height-1` of every layer. Equal
 * to the Rust `PRUNED_POSITION_BITS` constant, which asserts the same value.
 */
export const PRUNED_POSITION_BITS = 0xfe008080;

/** WOTS+C: 53 chains of 3-bit digits after one leading zero bit, digits adding up to 232. */
export const WOTS_CHAINS = 53;
export const WOTS_DIGIT_BITS = 3;
export const WOTS_MAX_DIGIT = 7;
export const WOTS_DIGIT_SUM = 232;
export const WOTS_COUNTER_BYTES = 4;
/** One WOTS+C signature: the 4-byte counter and 53 chain values. */
export const WOTS_BYTES = 1064; // 4 + 53 * 20
/** One FORS proof: a revealed secret and ten siblings. */
export const FORS_PROOF_BYTES = 220; // (1 + 10) * 20

/** Public key: the 20-byte public seed S, then the 20-byte hypertree root. */
export const PUBLIC_KEY_BYTES = 40;
/** Signature: R, 18 FORS proofs, then per layer a WOTS+C signature and its sibling path. */
export const SIGNATURE_BYTES = 7812;
/** Longest signing context, as in FIPS 205. */
export const MAX_CONTEXT_BYTES = 255;
/** Key input K: 40 bytes, consumed by key setup. */
export const SECRET_BYTES = 40;

/** Start of each layer's WOTS+C signature in the wire format. */
export const WOTS_OFFSETS: readonly number[] = Object.freeze([3980, 5204, 6428]);

/** Hash roles, written to byte 9 of every address. See spec "Addresses". */
export const ROLE_WOTS_CHAIN = 0;
export const ROLE_WOTS_PK = 1;
export const ROLE_TREE = 2;
export const ROLE_FORS = 3;
export const ROLE_FORS_ROOTS = 4;
export const ROLE_WOTS_SECRET = 5;
export const ROLE_FORS_SECRET = 6;

function label(text: string, size: number): Uint8Array {
  const out = new Uint8Array(size);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}

/** BLAKE2 personalization fields: `ZPQ` + role + `v1`, zero padded to the field width. */
export const PERS_MSG: Uint8Array = /* @__PURE__ */ label('ZPQMSGv1', 16);
export const PERS_DGS: Uint8Array = /* @__PURE__ */ label('ZPQDGSv1', 16);
export const PERS_RND: Uint8Array = /* @__PURE__ */ label('ZPQRNDv1', 16);
export const PERS_WOT: Uint8Array = /* @__PURE__ */ label('ZPQWOTv1', 8);
export const PERS_PRN: Uint8Array = /* @__PURE__ */ label('ZPQPRNv1', 16);

/**
 * The 171-byte parameter block P that key derivation hashes. Sixteen big-endian 32-bit
 * integers, then six length-prefixed labels. Only signing needs it, so a verifier-only bundle
 * drops it.
 */
export function parameterBlock(): Uint8Array<ArrayBuffer> {
  const ints = [20, 18, 10, 0, 3, 8, 7, 8, 7, 16, 9, 3, 53, 232, 1, 4];
  const labels = [PERS_MSG, PERS_DGS, PERS_RND, PERS_WOT, PERS_PRN, label('BLAKE2s-256', 11)];
  const out = new Uint8Array(171);
  const view = new DataView(out.buffer);
  let pos = 0;
  for (const x of ints) {
    view.setUint32(pos, x, false);
    pos += 4;
  }
  for (const l of labels) {
    view.setUint32(pos, l.length, false);
    out.set(l, pos + 4);
    pos += 4 + l.length;
  }
  if (pos !== out.length) throw new Error('parameter block size');
  return out;
}
