import { blake2b } from '@noble/hashes/blake2.js';
import { concatBytes } from '@noble/hashes/utils.js';
import * as fc from 'fast-check';
import { deepStrictEqual as eql } from 'node:assert';
import { messageDigest } from '../../src/_hash.ts';
import { MAX_CONTEXT_BYTES, N, PERS_DGS, PERS_MSG } from '../../src/_params.ts';
import {
  fromSeed,
  type KeyMode,
  PUBLIC_KEY_BYTES,
  PUBLIC_SEED_BYTES,
  SECRET_BYTES,
  SIGNATURE_BYTES,
} from '../../src/sign.ts';
import { isCanonical, verify } from '../../src/verify.ts';
import { enc, rust } from '../oracle/index.ts';
import { type Case, katCases, vector } from '../utils.ts';

type Example = Omit<Case, 'raw'>;

export type Property<T> = { inputs: fc.Arbitrary<T>; check: (value: T) => void };

function property<T>(inputs: fc.Arbitrary<T>, check: (value: T) => void): Property<T> {
  return { inputs, check };
}

function verdicts(c: Example) {
  const { signature, message, publicKey, context } = c;
  eql(verify(signature, message, publicKey, context), c.valid, `verify ${c.name}`);
  eql(isCanonical(signature, message, publicKey, context), c.canonical, `canonical ${c.name}`);
}

function requests(c: Example) {
  const fields = [c.publicKey, c.message, c.context, c.signature].map(enc).join(' ');
  return ['verify ' + fields, 'canon ' + fields];
}

export function verification(withRust: boolean) {
  const corpus: Example[] = katCases().cases;
  const publicKey = vector('pk.bin');
  for (let n = 130; n <= 139; n++) {
    corpus.push({
      name: `fixture ${n}`,
      valid: true,
      canonical: true,
      publicKey,
      message: vector(`${n}.msg`),
      context: new Uint8Array(),
      signature: vector(`${n}.sig`),
    });
  }
  // Always cover the entire corpus. Rust sees only the bytes, so batch its checks once.
  const answers = withRust ? rust(corpus.flatMap(requests)) : undefined;
  for (const [i, c] of corpus.entries()) {
    verdicts(c);
    if (answers)
      eql(answers.slice(i * 2, i * 2 + 2), [String(+c.valid), String(+c.canonical)], c.name);
  }
  console.log(`Checked ${corpus.length} reference vectors`);

  // Pack the same four fields into disjoint views of a shared allocation, varying the
  // offsets and backing type. Neither predicate may modify the fields or the gaps.
  const layout = fc.record({
    index: fc.integer({ min: 0, max: corpus.length - 1 }),
    gaps: fc.uint8Array({ minLength: 5, maxLength: 5 }),
    fill: fc.integer({ min: 0, max: 255 }),
    buffer: fc.boolean(),
  });
  return property(layout, ({ index, gaps, fill, buffer }) => {
    const c = corpus[index];
    const fields = [c.signature, c.message, c.publicKey, c.context];
    const size = fields.reduce(
      (n, b) => n + b.length,
      gaps.reduce((n, gap) => n + gap, 0)
    );
    const storage = (buffer ? Buffer.alloc(size) : new Uint8Array(size)).fill(fill);
    let offset = 0;
    const [signature, message, publicKey, context] = fields.map((field, i) => {
      offset += gaps[i];
      storage.set(field, offset);
      const start = offset;
      offset += field.length;
      return storage.subarray(start, offset);
    });
    const before = Uint8Array.from(storage);
    verdicts({ ...c, signature, message, publicKey, context });
    eql(Uint8Array.from(storage), before, `input changed: ${c.name}`);
  });
}

const bytes = (n: number) => fc.uint8Array({ minLength: n, maxLength: n });
const variableBytes = (max: number, lengths: number[]) =>
  fc.oneof(fc.constantFrom(...lengths), fc.integer({ min: 0, max })).chain(bytes);

const framed = {
  message: variableBytes(4096, [0, 1, 32, 36, 63, 64, 65, 127, 128, 129, 1000, 4096]),
  context: variableBytes(MAX_CONTEXT_BYTES, [0, 1, 6, 15, 254, MAX_CONTEXT_BYTES]),
};

export function digest() {
  const inputs = fc.record({ randomizer: bytes(N), pk: bytes(PUBLIC_KEY_BYTES), ...framed });
  return property(inputs, ({ randomizer, pk, message, context }) => {
    // One-shot transcript and string slicing, independent of the streaming and bit readers.
    const prefix = Uint8Array.of(0, context.length);
    const inner = blake2b(concatBytes(randomizer, pk, prefix, context, message), {
      personalization: PERS_MSG,
    });
    const d = blake2b(concatBytes(randomizer, pk.subarray(0, N), inner), {
      personalization: PERS_DGS,
    });
    const bits = Array.from(d, (b) => b.toString(2).padStart(8, '0')).join('');
    const leaves = Array.from({ length: 18 }, (_, i) =>
      parseInt(bits.slice(10 * i, 10 * i + 10), 2)
    );
    const index = parseInt(bits.slice(180, 212), 2);
    eql(messageDigest(randomizer, pk, { message, context }), { leaves, index });
  });
}

export function signing(mode: KeyMode, withRust: boolean) {
  const inputs = fc.record({
    secret: bytes(SECRET_BYTES),
    seed: bytes(PUBLIC_SEED_BYTES),
    ...framed,
  });
  return property(inputs, ({ secret, seed, message, context }) => {
    // Hand the signer its own disposable input. The generated case must remain replayable.
    const k = secret.slice();
    const key = fromSeed(mode, k, seed.slice());
    try {
      eql(k, new Uint8Array(SECRET_BYTES), 'secret wiped');
      const publicKey = key.publicKey();
      eql(publicKey.length, PUBLIC_KEY_BYTES);
      const signature = key.sign(message.slice(), context.slice());
      eql(signature.length, SIGNATURE_BYTES);
      eql(key.sign(message.slice(), context.slice()), signature, 'deterministic signature');
      const c = {
        name: mode,
        publicKey,
        message,
        context,
        signature,
        valid: true,
        canonical: true,
      };
      verdicts(c);
      if (withRust) {
        const material = [mode, enc(secret), enc(seed)].join(' ');
        const [pk, sig, valid, canonical] = rust([
          'pk ' + material,
          ['sign', material, enc(message), enc(context)].join(' '),
          ...requests(c),
        ]);
        eql(pk, enc(publicKey), 'Rust public key');
        eql(sig, enc(signature), 'Rust signature');
        eql([valid, canonical], ['1', '1'], 'Rust verify and is_canonical');
      }
    } finally {
      key.destroy();
    }
  });
}
