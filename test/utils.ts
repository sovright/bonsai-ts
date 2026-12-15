import { hexToBytes } from '@noble/hashes/utils.js';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = join(dirname(fileURLToPath(import.meta.url)), 'vectors');
const manifest = JSON.parse(readFileSync(join(dir, 'manifest.json'), 'utf8'));
export const referenceCommit: string = manifest.commit;

/** Reads a vector file, refusing it unless its SHA-256 matches the pinned manifest. */
export function vector(name: string): Uint8Array {
  const entry = manifest.files[name];
  if (!entry) throw new Error(`vector ${name} is not in the manifest`);
  const bytes = readFileSync(join(dir, name));
  const sum = createHash('sha256').update(bytes).digest('hex');
  if (sum !== entry.sha256) throw new Error(`vector ${name} changed: ${sum}`);
  return new Uint8Array(bytes);
}

export const KAT_SHA256 = 'fa06fb28292d49c3011a534a690dcce866311c1bcc60281a1870cebc550a0dbb';

const HEX = /^(?:[0-9a-f]{2})*$/;
function hex(value: unknown, field: string): Uint8Array {
  if (typeof value !== 'string' || !HEX.test(value)) throw new Error(`${field}: strict hex`);
  return hexToBytes(value);
}

export type Case = {
  name: string;
  valid: boolean;
  canonical: boolean;
  publicKey: Uint8Array;
  message: Uint8Array;
  context: Uint8Array;
  signature: Uint8Array;
  raw: any;
};

/** The 36 labelled cases, strictly parsed. Intentionally malformed lengths are preserved. */
export function katCases(): { kat: any; cases: Case[] } {
  const bytes = vector('kat.json');
  if (createHash('sha256').update(bytes).digest('hex') !== KAT_SHA256) throw new Error('kat.json');
  const kat = JSON.parse(new TextDecoder().decode(bytes));
  const names = new Set<string>();
  const cases: Case[] = kat.cases.map((c: any) => {
    for (const field of ['name', 'valid', 'public_key', 'message', 'context', 'signature'])
      if (!(field in c)) throw new Error(`${c.name}: missing ${field}`);
    if (names.has(c.name)) throw new Error(`duplicate case ${c.name}`);
    names.add(c.name);
    return {
      name: c.name,
      valid: c.valid,
      canonical: c.valid && c.name !== 'second-counter-in-layer-0',
      publicKey: hex(c.public_key, 'public_key'),
      message: hex(c.message, 'message'),
      context: hex(c.context, 'context'),
      signature: hex(c.signature, 'signature'),
      raw: c,
    };
  });
  if (cases.length !== 36) throw new Error('expected 36 cases');
  return { kat, cases };
}

/** The ten honest signer traces: cases with a secret K. */
export function honestCases(): Case[] {
  return katCases().cases.filter((c) => c.raw.secret !== undefined);
}

export type Example = Omit<Case, 'raw'>;

/** Labelled RC2 cases followed by the ten binary fixtures in numeric order. */
export function verificationCases(): Example[] {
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
  return corpus;
}

export { hex };
