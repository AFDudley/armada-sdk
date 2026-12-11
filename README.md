# @armada/sdk

`@armada/sdk` is the TypeScript SDK for the Armada shielded-pool protocol. It provides
wallet cryptography that runs unmodified in the browser and in Node, keeps a wallet's
Poseidon Merkle tree in sync with on-chain commitments, builds the witnesses for shielded
transaction proofs, and accounts for shielded fees paid alongside a transaction.

A live end-to-end walkthrough of the SDK driving a real shielded transaction is here:
https://afdudley.github.io/armada-laconic/armada-client-option2-e2e-demo.html

## What it does

- **Wallet cryptography.** Key derivation, note encryption/decryption, spend-authorization
  signing, and local storage of wallet state — all browser-safe (no Node-only APIs) and
  Node-safe (works unmodified under Node as well).
- **Merkle tree sync.** Scans on-chain events and keeps a wallet's Poseidon Merkle tree
  of commitments synchronized, so notes can be located and spent.
- **Transaction witness building.** `prove()` builds and proves the witness for a
  user-signed spend. `proveOwnedTransaction()` (together with `ownedNpk()` for deriving
  a contract-owned note's public key) builds and proves the witness for a transaction
  spent by a contract, rather than by a wallet-held private key.
- **Shielded fee accounting.** Tracks and accounts for the shielded fee output a
  transaction pays (for example, a relayer's fee note), alongside its primary outputs.

## Package layout

The package is published as `@armada/sdk` with the following subpath exports:

- `@armada/sdk/core` — the pinned, byte-compatible crypto core (Poseidon/BN254, commitments,
  nullifiers, Merkle math, note encryption, EdDSA spend authorization, transaction
  serialization).
- `@armada/sdk/wallet` — the wallet layer: storage, sync, keys and signers, preflight, and
  transaction building.
- `@armada/sdk/prover` — witness building and proof generation (`prove`,
  `proveOwnedTransaction`, `ownedNpk`), including a prebuilt Web Worker entry at
  `@armada/sdk/prover/worker`.
- `@armada/sdk/internal` — the SDK's internal building blocks (scan engine, storage keys,
  planning/proving pipeline), exposed for advanced use with no compatibility promise.
- `@armada/sdk/node` — Node-only adapters, such as `FilesystemArtifactSource`.

`armada-client` consumes `@armada/sdk` as its single authoritative wallet and transaction
witness core: it does not reimplement wallet cryptography, Merkle sync, or witness
building — it calls into this package for all of it.

## Build and test

```sh
npm run build   # builds the vendored crypto core, then tsup-bundles every subpath export
npm test        # runs the vitest suite, including the differential crypto vector suite
```

Other useful scripts: `npm run typecheck`, `npm run lint`, `npm run test:vectors` (the
crypto-core differential vector suite alone), and `npm run docs:api` /
`npm run docs:dev` for generated and hand-written documentation.

## Canonical spec

`SPEC.md` is the authoritative specification and phased implementation plan for this SDK.
Read it first for anything not covered here.

## Provenance

`vendor/railgun-engine/` holds a pruned subset of the Railgun engine's MIT-licensed
TypeScript sources at tag `v9.6.0`, with tag↔npm verification recorded in `NOTICE.md`.
PPOI (proof of innocence) is not included — it was stripped at vendor time.
