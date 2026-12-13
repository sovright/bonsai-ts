import { bytesToHex } from '@noble/hashes/utils.js';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { referenceCommit } from '../utils.ts';

const here = dirname(fileURLToPath(import.meta.url));
// The Cargo path dependency is fixed. BONSAI_REF only relocates the Python verifier.
export const checkout = join(here, '..', '..', '..', 'bonsai-ref');
const ref = process.env.BONSAI_REF ?? checkout;
const binary = process.platform === 'win32' ? 'bonsai-oracle.exe' : 'bonsai-oracle';
const target = join(here, 'target');
const executable = join(target, 'release', binary);
export const available = existsSync(executable) && existsSync(join(ref, 'host', 'verify.py'));

export function checkReference() {
  if (!existsSync(join(checkout, '.git')))
    throw new Error(`Expected valargroup/bonsai at ${checkout}. See README.md for setup.`);
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: checkout, encoding: 'utf8' }).trim();
  if (git('rev-parse', 'HEAD') !== referenceCommit || git('status', '--porcelain'))
    throw new Error(`Expected a clean checkout of ${referenceCommit} at ${checkout}`);
}

export function buildRust() {
  checkReference();
  execFileSync('cargo', ['build', '--release', '--locked', '--target-dir', target], {
    cwd: here,
    stdio: 'inherit',
  });
}

export const enc = (b: Uint8Array) => (b.length ? bytesToHex(b) : '-');

export function rust(lines: string[]): string[] {
  const out = execFileSync(executable, { input: lines.join('\n') + '\n', maxBuffer: 1 << 28 });
  return out.toString().trim().split('\n');
}

export function python(lines: string[], root = ref): string[] {
  const out = execFileSync('python3', ['-I', join(here, 'verify_py.py'), root], {
    input: lines.join('\n') + '\n',
    maxBuffer: 1 << 28,
  });
  return out.toString().trim().split('\n');
}
