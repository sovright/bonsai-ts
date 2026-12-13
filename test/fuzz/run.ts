import * as fc from 'fast-check';
import { randomInt } from 'node:crypto';
import { parseArgs } from 'node:util';
import { buildRust } from '../oracle/index.ts';
import { digest, type Property, signing, verification } from './properties.ts';

const { values } = parseArgs({
  options: {
    target: { type: 'string' },
    runs: { type: 'string' },
    seed: { type: 'string' },
    path: { type: 'string' },
    rust: { type: 'boolean', default: false },
    help: { type: 'boolean' },
  },
});
if (values.help) {
  console.log(`npm run fuzz -- [--target digest|verify|sign|custody] [--runs N] [--seed N] [--path PATH] [--rust]
Defaults to 100 digests, 100 verification layouts and 3 regular keys. Custody is opt-in (1 key).
Use --path with --seed and --target to replay a fast-check failure.`);
  process.exit(0);
}

const { target, path, rust } = values;
if (target !== undefined && !['digest', 'verify', 'sign', 'custody'].includes(target))
  throw new Error('Expected --target digest, verify, sign or custody');
function integer(value: string, min: number, flag: string) {
  const n = Number(value);
  if (!/^-?\d+$/.test(value) || n < min || n > 0x7fffffff)
    throw new Error(`Expected ${flag} between ${min} and 2147483647`);
  return n;
}
const seed =
  values.seed === undefined ? randomInt(0x80000000) : integer(values.seed, -0x80000000, '--seed');
const runs = values.runs === undefined ? undefined : integer(values.runs, 1, '--runs');
if (path !== undefined && (!target || values.seed === undefined || !/^\d+(:\d+)*$/.test(path)))
  throw new Error('Replay requires --target, --seed and a numeric --path such as 3:1');

if (path !== undefined && runs !== undefined) throw new Error('Choose --path or --runs');
if (path !== undefined) for (const n of path.split(':')) integer(n, 0, '--path');

function run<T>(name: string, { inputs, check }: Property<T>, defaults: number) {
  if (path !== undefined) {
    // fc.check can continue through sibling shrinks after a successful replay.
    // Sample one argument tuple, matching fc.property(inputs, check) below.
    const [args] = fc.sample(fc.tuple(inputs), { seed, path, numRuns: 1 });
    if (!args) throw new Error(`No case at path ${path}`);
    check(...args);
    console.log(`${name} replay passed seed=${seed} path=${path}`);
    return;
  }
  const numRuns = runs ?? defaults;
  console.log(`${name} seed=${seed} runs=${numRuns}`);
  const result = fc.check(fc.property(inputs, check), {
    seed,
    numRuns,
    // Key setup is expensive. Skip shrinking for signing.
    endOnFailure: name === 'sign' || name === 'custody',
  });
  if (result.failed) {
    const script = rust ? 'fuzz:rust' : 'fuzz';
    const replay = `npm run ${script} -- --target ${name} --seed=${seed} --path ${result.counterexamplePath}`;
    throw new Error(`Replay with ${replay}`, { cause: result.errorInstance });
  }
  console.log(`${name} passed ${result.numRuns} cases`);
}

if (rust) buildRust();
if (!target || target === 'digest') run('digest', digest(), 100);
if (!target || target === 'verify') run('verify', verification(rust), 100);
if (!target || target === 'sign') run('sign', signing('regular', rust), 3);
if (target === 'custody') run('custody', signing('custody', rust), 1);
