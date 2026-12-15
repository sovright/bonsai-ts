// Public restore inputs from Valar's release-testing-4. Never use these keys for funds.
import { deepStrictEqual as eql } from 'node:assert';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { fromSeed } from '../src/sign.ts';
import { isCanonical, verify } from '../src/verify.ts';
import { checkout, checkReference, enc, python } from './oracle/index.ts';
import { KAT_SHA256, referenceCommit, verificationCases } from './utils.ts';

const { values } = parseArgs({ options: { regular: { type: 'boolean' } } });
const manifest = JSON.parse(readFileSync(new URL('./rc2-restores.json', import.meta.url), 'utf8'));
eql(manifest.revisions.canonical, referenceCommit, 'reference revision');
eql(manifest.kat_sha256, KAT_SHA256, 'RC2 labelled vectors');
checkReference();
const cases = verificationCases();
const messages = [
  new TextEncoder().encode('Bonsai compatibility, public message A'),
  Uint8Array.from({ length: 251 }, (_, i) => i),
];
const context = new Uint8Array();
const sha = (bytes: Uint8Array) => createHash('sha256').update(bytes).digest('hex');
const ids = values.regular ? [0, 2] : [0, 1, 2, 3];
for (const id of ids) {
  const mode = id % 2 === 0 ? 'regular' : 'custody';
  console.log(`Restoring RC2 k${id} (${mode})`);
  const seed = (role: number) => Uint8Array.from({ length: 20 }, (_, i) => 50 * id + 7 * role + i);
  const key = fromSeed(mode, Uint8Array.of(...seed(0), ...seed(1)), seed(2));
  try {
    const publicKey = key.publicKey();
    const file = `k${id}.pk`;
    eql(sha(publicKey), manifest.sha256[file], file);
    for (const [i, message] of messages.entries()) {
      const name = `k${id}m${i}.sig`;
      const signature = key.sign(message, context);
      eql(sha(signature), manifest.sha256[name], name);
      cases.push({ name, publicKey, message, context, signature, valid: true, canonical: true });
    }
  } finally {
    key.destroy();
  }
}

// Use the pinned Python verifier even if BONSAI_REF points at a different revision.
const answers = python(
  cases.map((c) => [c.publicKey, c.message, c.context, c.signature].map(enc).join(' ')),
  checkout
);
eql(answers.length, cases.length);
for (const [i, c] of cases.entries()) {
  const { signature, message, publicKey, context } = c;
  eql(answers[i], String(+c.valid), `Python verify ${c.name}`);
  eql(verify(signature, message, publicKey, context), c.valid, `TS verify ${c.name}`);
  eql(isCanonical(signature, message, publicKey, context), c.canonical, `TS canonical ${c.name}`);
}
console.log(`RC2 passed for ${ids.length} restores and ${cases.length} verification cases`);
