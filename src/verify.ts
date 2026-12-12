/**
 * Bonsai `ZPQ-B2SB-160` signature verification, and the wallet-side canonicality check.
 *
 * Bonsai is a stateless hash-based signature: a FORS few-time signature over the message
 * digest, under a three-layer hypertree of WOTS+C one-time signatures (heights 8, 8 and 16).
 * Every hash is BLAKE2s-256 or BLAKE2b-512.
 *
 * Specification and reference implementation, pinned:
 * https://github.com/valargroup/bonsai/tree/b6ae0471b02d5ffef92ccbec01105f514ecc264c
 *
 * Unaudited. This module contains no signing code.
 * @example
 * ```js
 * import { verify, isCanonical } from 'bonsai-ts/verify.js';
 * const context = new Uint8Array(0); // the signer's context; empty if none
 * const ok = verify(signature, message, publicKey, context);
 * // A wallet can also check, before it broadcasts, that the signer took the smallest counters.
 * const canonical = isCanonical(signature, message, publicKey, context);
 * ```
 * @module
 */
import {
  equalBytes,
  foldPath,
  Hashes,
  messageDigest,
  readBe32,
  view,
  type Framed,
} from './_hash.ts';
import {
  HEIGHTS,
  LAYERS,
  MAX_CONTEXT_BYTES,
  N,
  PUBLIC_KEY_BYTES,
  ROLE_TREE,
  SIGNATURE_BYTES,
  WOTS_BYTES,
  WOTS_OFFSETS,
} from './_params.ts';
import { forsPublicKey, wotsPublicKey } from './_tree.ts';
import { digitsQualify } from './_hash.ts';

export { MAX_CONTEXT_BYTES, PUBLIC_KEY_BYTES, SIGNATURE_BYTES } from './_params.ts';

type Inputs = { sig: Uint8Array; framed: Framed; pk: Uint8Array };

function inputs(args: IArguments): Inputs | undefined {
  if (args.length !== 4) throw new TypeError('expected (signature, message, publicKey, context)');
  const sig = view(args[0], 'signature');
  const message = view(args[1], 'message');
  const pk = view(args[2], 'publicKey');
  const context = view(args[3], 'context');
  if (sig.length !== SIGNATURE_BYTES || pk.length !== PUBLIC_KEY_BYTES) return undefined;
  if (context.length > MAX_CONTEXT_BYTES) return undefined;
  return { sig, framed: { context, message }, pk };
}

/**
 * Walks a signature from the message digest to the top root. With `canonical`, also requires
 * that no smaller counter qualifies in any layer. Returns the recomputed root, or undefined.
 */
function recoverRoot({ sig, framed, pk }: Inputs, canonical: boolean): Uint8Array | undefined {
  const hashes = new Hashes(pk.subarray(0, N));
  try {
    const digest = messageDigest(sig.subarray(0, N), pk, framed);
    let signed = forsPublicKey(hashes, digest, sig);
    let index = digest.index;
    for (let layer = 0; layer < LAYERS; layer++) {
      const height = HEIGHTS[layer];
      // Leaf from the low `height` bits, tree from the rest. Height 16 at the top leaves tree 0.
      const leaf = index & ((1 << height) - 1);
      const tree = index >>> height;
      const start = WOTS_OFFSETS[layer];
      const wots = sig.subarray(start, start + WOTS_BYTES);
      const counter = readBe32(wots, 0);
      const g = hashes.g(layer, tree, leaf, signed, counter);
      if (!digitsQualify(g)) return undefined;
      if (canonical) {
        // Wallet check only: an earlier qualifying counter means the signer skipped one.
        for (let smaller = 0; smaller < counter; smaller++)
          if (digitsQualify(hashes.g(layer, tree, leaf, signed, smaller))) return undefined;
      }
      const node = wotsPublicKey(hashes, layer, tree, leaf, g, wots);
      const path = sig.subarray(start + WOTS_BYTES, start + WOTS_BYTES + height * N);
      signed = foldPath(hashes, layer, tree, ROLE_TREE, 0, node, leaf, path);
      index = tree;
    }
    return signed;
  } finally {
    hashes.destroy();
  }
}

/**
 * Whether `signature` is a valid Bonsai signature of the exact `message` bytes under
 * `publicKey` and the signer's `context`.
 *
 * Consensus rule: it accepts any qualifying one-time counter. It never consults the key mode
 * (absent from the wire), rederives the randomizer or searches earlier counters.
 *
 * @param signature - 7,812 bytes. Any other length returns false.
 * @param message - the signed bytes, any length.
 * @param publicKey - 40 bytes: public seed, then root. Any other length returns false.
 * @param context - required, 0..255 bytes; pass `new Uint8Array(0)` for none. Longer returns false.
 * @returns true only for a valid signature. Invalid data never throws.
 * @throws TypeError if an argument is missing, extra, not a Uint8Array, or backed by shared,
 *   detached or resizable memory.
 */
export function verify(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array
): boolean {
  (void signature, message, publicKey, context);
  const parsed = inputs(arguments);
  if (!parsed) return false;
  const root = recoverRoot(parsed, false);
  return root !== undefined && equalBytes(root, parsed.pk.subarray(N));
}

/**
 * Whether {@link verify} accepts the signature and each of its three one-time signatures uses
 * the smallest counter that qualifies for the node it signs.
 *
 * Not a consensus rule: a node must not reject a signature that fails this check. A wallet runs
 * it before broadcasting, to catch a signer that skipped a counter. It cannot tell which
 * randomizer the signer tried first. It costs about 12,400 extra digit hashes on average, so keep
 * it off untrusted request paths. Arguments, results and errors are as for {@link verify}.
 */
export function isCanonical(
  signature: Uint8Array,
  message: Uint8Array,
  publicKey: Uint8Array,
  context: Uint8Array
): boolean {
  (void signature, message, publicKey, context);
  const parsed = inputs(arguments);
  if (!parsed) return false;
  // Verify first, so an invalid signature never triggers a predecessor scan.
  const root = recoverRoot(parsed, false);
  if (root === undefined || !equalBytes(root, parsed.pk.subarray(N))) return false;
  const again = recoverRoot(parsed, true);
  return again !== undefined && equalBytes(again, root);
}
