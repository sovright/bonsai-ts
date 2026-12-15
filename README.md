# bonsai-ts

Pure TypeScript implementation of [Bonsai](https://github.com/valargroup/bonsai) `ZPQ-B2SB-160`,
a stateless post-quantum hash-based signature (FORS + three-layer WOTS+C hypertree over
BLAKE2s-256 / BLAKE2b-512), following the conventions of the
[noble](https://paulmillr.com/noble/) libraries.

> **Status: work in progress, unaudited, not published to npm.** Not affiliated with or reviewed by
> the noble project. Do not use with real keys.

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

## Not done yet

- Performance work. Custody setup is about 25 s single-threaded, and regular signing about 0.5 s
  with the double computation. Next: a direct BLAKE2s compression path and worker-based custody
  setup, each measured before and after.
- Packaging: JSR manifest, `jsbt-check`, CI matrix (Node 20/22/24/26, Bun, Deno, browser),
  `npm pack` consumer test, size budgets.
- Property and fuzz tests beyond the seeded crosstest. Memory/wipe observation tests.
- Independent review. The open upstream issues on signer fault behaviour (#42, #47, #59) apply.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option.

This port follows the Bonsai reference implementation,
[valargroup/bonsai](https://github.com/valargroup/bonsai), which is licensed under Apache-2.0.
`test/vectors/` is copied unmodified from valargroup/bonsai under that license, included as
`test/vectors/UPSTREAM-LICENSE`.
