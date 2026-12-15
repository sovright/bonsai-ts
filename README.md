# bonsai-ts

Pure TypeScript implementation of [Bonsai](https://github.com/valargroup/bonsai) `ZPQ-B2SB-160`,
a stateless post-quantum hash-based signature (FORS + three-layer WOTS+C hypertree over
BLAKE2s-256 / BLAKE2b-512), following the conventions of the
[noble](https://paulmillr.com/noble/) libraries.

- Pinned reference: valargroup/bonsai
  [`b6ae0471b02d5ffef92ccbec01105f514ecc264c`](https://github.com/valargroup/bonsai/tree/b6ae0471b02d5ffef92ccbec01105f514ecc264c)
  (RC2 wire profile plus `is_canonical`). This is the same scheme and test vectors as the
  released [`zpq-blake2-160` 0.4.0](https://github.com/valargroup/bonsai/blob/main/CHANGELOG.md),
  which changed only documentation since this commit. No version byte is on the wire: a different
  revision is a different scheme.
- One runtime dependency: `@noble/hashes` 2.5.0 (exact), for BLAKE2.
- 7,812-byte signatures, 40-byte public keys, 0..255-byte context.

## Usage

```js
import { verify, isCanonical } from 'bonsai-ts/verify.js'; // contains no signing code
import { fromSeed } from 'bonsai-ts/sign.js';
import { randomBytes } from '@noble/hashes/utils.js';

const secret = randomBytes(40); // K, Bonsai-only. fromSeed WIPES it in place.
const publicSeed = randomBytes(20); // S, fresh per key
const key = fromSeed('regular', secret, publicSeed); // or 'custody'
const publicKey = key.publicKey();
const context = new TextEncoder().encode('ZcashT'); // required; new Uint8Array(0) for none
const sig = key.sign(msg, context);
verify(sig, msg, publicKey, context); // true; signature first, as in noble
isCanonical(sig, msg, publicKey, context); // wallet-side check, not a consensus rule
key.destroy();
```

- `verify` / `isCanonical` return `false` for invalid data (bad lengths, context over 255, bad
  digits, wrong root) and throw `TypeError` only for programmer errors (missing/extra arguments,
  non-`Uint8Array`, shared/detached/resizable memory).
- `fromSeed` throws before taking ownership of K (`TypeError` / `RangeError`); once it accepts the
  arguments it wipes K, even if setup fails.
- `sign` is deterministic. Before returning, it computes the signature twice and requires both
  to match and to pass `isCanonical`; on a mismatch it destroys the key and throws. The second
  pass uses its own copies of the seeds and its own hash scratch (the top tree is shared).

**Budgets are the application's job.** Regular keys allow 2²¹ signatures, custody keys 2²⁸, across
every copy and restore. The library cannot count them durably.

## What is verified

| Check                                                                                                                                                                        | Result                                         |
| ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------- |
| 36 labelled KAT cases (`verify` and `isCanonical` matrix, incl. `second-counter-in-layer-0`: valid, not canonical)                                                           | pass                                           |
| 10 binary fixtures 130..139                                                                                                                                                  | verify, canonical, and re-signed byte for byte |
| 7 regular + 3 custody signatures from the KAT keys                                                                                                                           | byte-identical to Rust                         |
| Every recorded intermediate of the 10 honest traces (derived seeds, R counters, FORS leaves, J, FORS key, WOTS counters, 63 omitted siblings)                                | match                                          |
| Hash-call cost: 435 F, 212 H, 4 T, 3 G, 1 digest per valid verify; zero hashes for bad lengths; early stop on a bad digit check                                              | match the Rust cost tests                      |
| Differential: fresh random keys, JS signatures vs the Rust signer; verdicts on mutated inputs vs Rust `verify`, Rust `is_canonical` and the upstream Python `host/verify.py` | agree                                          |
| Every single-bit change to fixture 130 (slow)                                                                                                                                | rejected                                       |
| Node 26, Bun                                                                                                                                                                 | pass                                           |
| Verifier-only bundle                                                                                                                                                         | ~6.5 KB gzip (with BLAKE2); no signer code     |

## Development

```sh
npm ci --ignore-scripts
npm test            # fast suite
npm run test:slow   # + custody signing, full bit sweep, more crosstest keys
npm run build
npm run benchmark   # add `custody` for custody setup

# Differential oracle (needs Rust and Python 3):
git clone https://github.com/valargroup/bonsai ../bonsai-ref
git -C ../bonsai-ref checkout b6ae0471b02d5ffef92ccbec01105f514ecc264c
(cd test/oracle && cargo build --release)
```

`test/vectors/` is the upstream `vectors/` directory, copied unmodified, with a SHA-256 manifest;
tests refuse any file whose hash changed.

### Property-based fuzzing

Use Node 24 and `npm ci --ignore-scripts`. The [fast-check runner](test/fuzz/run.ts) generates
disposable test inputs. Its seeds are public and reproducible. Never use these keys for funds.

```sh
npm run fuzz
npm run fuzz -- --target digest --runs 1000 --seed 600
npm run fuzz -- --target verify --seed 12345 --path 2
npm run fuzz:rust -- --seed 12345
npm run fuzz:rust -- --target custody
```

| Target    | Default cases | Checks                                                                                                                                                                                               |
| --------- | ------------: | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `digest`  |           100 | Compare streaming message framing, 18 FORS leaves and the 32-bit index with one-shot BLAKE2b and a separate bit reader. Both use noble for hashing.                                                  |
| `verify`  |           100 | First check all 36 labelled cases and 10 binary fixtures. Then vary offsets, padding and Buffer or Uint8Array storage while preserving the vector bytes. Check both verdicts and input immutability. |
| `sign`    |             3 | Generate regular keys, messages up to 4,096 bytes and contexts up to 255 bytes. Check secret wiping, repeat signing, verification and canonicality.                                                  |
| `custody` |     1, opt-in | Run the same signing checks with a full custody tree. Setup can take minutes.                                                                                                                        |

Without `--target`, the runner runs the first three targets. `--runs` sets the count **per target**.
Each run prints its seed. On a generated failure, copy the printed command to replay one case
with the same checkout and lockfile. Digest and layout failures shrink automatically. Signing
stops at the first failure to avoid repeated tree construction. Vector failures identify the
fixture directly.

`fuzz:rust` requires Cargo with Rust 1.87+ and the clean sibling checkout from the setup above.
It checks the commit against `test/vectors/manifest.json` and builds the locked release oracle
before testing. It compares both verdicts on every reference vector and checks public keys,
signature bytes and both verdicts on every generated signing case. Digest and JavaScript view
checks run locally. Pull requests run the seeded Rust comparison. Manual runs of the
[workflow](.github/workflows/fuzz.yml) also generate a custody key.

Valar's [Rust campaign](https://github.com/valargroup/pq-fuzz) used coverage-guided libFuzzer.
This suite focuses on conformance to the TypeScript port's pinned revision. It generates valid
signing inputs and uses the repository's fixed negative vectors. It does not reproduce the
native instrumentation or hardware-wallet tests.

### RC2 release compatibility

Use the clean sibling checkout above and Python 3. The restore tests use only public test
inputs from [Valar’s release matrix](https://github.com/valargroup/pq-fuzz/blob/01eed46013176128fafde185cb937c57dbfc28fb/tools/release-pins/release_probe.rs).

```sh
npm run test:rc2 -- --regular  # two regular keys, 50 verification cases
npm run test:rc2               # two regular and two custody keys, 54 cases
npm run test:coverage          # Node 24 coverage for the default property tests
```

The [restore checksums](test/rc2-restores.json) record four public keys and eight signatures
that matched byte for byte across three Rust builds. They cover the RC2 release tag
(`58258f1`), [Valar’s December 10 replay](https://github.com/valargroup/pq-fuzz/pull/7)
(`33a3165`) and this port’s reference (`b6ae047`). Only the last has `is_canonical`.
The first two shipped 33 labelled vectors. All three verified the same expected verdicts
for the extended set of 36 labelled vectors and ten numbered fixtures.

The TypeScript test restores the same keys and signs both public messages with empty
contexts, then compares SHA-256 checksums with those recorded Rust results. It checks
TypeScript and the pinned Python verifier against the expected verdicts for the 46 vectors
and the newly signed messages. TypeScript checks canonicality separately. This command
uses recorded Rust results. Use `npm run fuzz:rust` for live comparisons with `b6ae047`.

Pull requests check regular restores. Manual workflow runs include custody. Both report
line, branch and function coverage for the TypeScript source files loaded by the default
property tests. Coverage excludes the separate restore and cross-language checks.
The property runner prints its random seed for replay with `npm run fuzz -- --seed N`.

## Not done yet

- Performance work. Custody setup is about 25 s single-threaded, and regular signing about 0.5 s
  with the double computation. Next: a direct BLAKE2s compression path and worker-based custody
  setup, each measured before and after.
- Packaging: JSR manifest, `jsbt-check`, CI matrix (Node 20/22/24/26, Bun, Deno, browser),
  `npm pack` consumer test, size budgets.
- Memory/wipe observation tests beyond caller-visible input checks.
- Independent review. The open upstream issues on signer fault behaviour (#42, #47, #59) apply.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option.

This port follows the Bonsai reference implementation,
[valargroup/bonsai](https://github.com/valargroup/bonsai), which is licensed under Apache-2.0.
`test/vectors/` is copied unmodified from valargroup/bonsai under that license, included as
`test/vectors/UPSTREAM-LICENSE`.
