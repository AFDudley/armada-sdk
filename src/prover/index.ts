// ABOUTME: Prover + artifact contracts (SPEC §4.5) — worker-first Groth16, injected artifact source.
// ABOUTME: snarkjs + WASM load inside the worker; a same-thread fallback exists for tests. FROZEN.

/** Circuit shape = (input count, output count, owned variant) → selects the compiled artifact set.
 * `owned` selects the TransactOwned circuit (P2a contract-owned-spend path, `${N}x${M}_owned` in
 * armada-circuits' build layout) instead of the ordinary Transact circuit — same (N, M) can have both. */
export interface CircuitShape {
  readonly nullifiers: number;
  readonly commitments: number;
  readonly owned?: boolean;
}

export interface ArtifactSet {
  readonly wasm: Uint8Array;
  readonly zkey: Uint8Array;
  readonly vkey: object;
  /**
   * The RAW vkey.json bytes, when the source can provide them. Integrity hashes the raw bytes (the
   * parsed `vkey` object can't be re-serialized canonically), so the manifest can cover the vkey too.
   * Optional for backward compatibility — a source that omits it simply skips the vkey integrity check.
   */
  readonly vkeyRaw?: Uint8Array;
}

/**
 * Resolves `(shape) → {wasm, zkey, vkey}` from `armada-circuits/build/` — filesystem (node) or
 * HTTP `/artifacts/` + IndexedDB cache (browser). SHA-256 manifest checked on load
 * (`ArtifactIntegrityError`). No IPFS, no hash whitelist, no `overrideArtifact`.
 */
export interface ArtifactSource {
  resolve(shape: CircuitShape, options?: ArtifactResolveOptions): Promise<ArtifactSet>;
}

/** Options for one `ArtifactSource.resolve` call. */
export interface ArtifactResolveOptions {
  /** Cancels the resolve (e.g. a download still in flight); it then rejects with `AbortedError`. */
  readonly signal?: AbortSignal;
}

/**
 * Proof progress. `fraction` runs 0→1 once across the WHOLE proof (never backwards when the phase
 * changes); `phase` names the current step — `'witness'` (witness calculation) then `'proving'` (Groth16).
 */
export interface ProofProgress {
  readonly phase: string;
  readonly fraction: number;
}

export interface Groth16Proof {
  readonly a: [string, string];
  readonly b: [[string, string], [string, string]];
  readonly c: [string, string];
}

export interface ProveOptions {
  readonly signal?: AbortSignal;
  readonly onProgress?: (p: ProofProgress) => void;
  /**
   * Opaque metadata to persist on-chain in the spend's change-note memo (issue #88 lever 3). The change
   * note is owned by the wallet, so a fresh chain scan recovers this blob on `history()` even after local
   * storage is cleared — use it for details not otherwise recoverable (fee breakdown, submission mode).
   * Ignored when the spend has no change note (`changeValue === 0`). Keep it compact: it costs calldata
   * gas (~16 gas/byte) and a non-empty change memo is a faint metadata-presence signal to observers.
   */
  readonly selfMetadata?: string;
  /**
   * Policy TTL (epoch ms, local clock) stamped on the returned `ProofHandle`s: past it, the handle refuses
   * to encode calldata (`ProofExpiredError`). A proof never expires on-chain, so this is for the app — e.g.
   * the deadline of the fee quote the plan binds, so a proof that outlived its quote isn't submitted.
   */
  readonly expiresAt?: number;
}

/**
 * Worker-based prover. `prove()` runs off the main thread; real progress events replace the
 * `yieldToPaint()` hack. `verify()` backs the self-check the SDK's `prove()` runs on every proof, and is
 * available for tests.
 */
export interface ProverAdapter {
  prove(formattedInputs: unknown, artifacts: ArtifactSet, options?: ProveOptions): Promise<Groth16Proof>;
  verify(proof: Groth16Proof, publicSignals: bigint[], vkey: object): Promise<boolean>;
  close(): Promise<void>;
}

// Artifact integrity.
export { verifyArtifactIntegrity, VerifiedArtifactSource, shapeKey, artifactDigest } from './manifest';
export type { ArtifactDigest, ArtifactManifest } from './manifest';

// snarkjs Groth16 provers — same-thread (node/tests) + worker protocol/adapter (off-main-thread).
export { createSnarkjsProver } from './snarkjs-prover';
export { createWorkerProver, createProverWorkerHandler, webWorkerChannel } from './worker-prover';
export type { WorkerChannel, ProverWorkerRequest, ProverWorkerReply, BrowserWorkerLike, WorkerProverOptions } from './worker-prover';

// Concrete artifact source — resolves compiled circuit artifacts by shape over HTTP. (The Node filesystem
// source is on the `@armada/sdk/node` entry, so browser bundles never see `node:fs`.)
export { HttpArtifactSource } from './artifact-source';
export type { HttpArtifactSourceOptions } from './artifact-source';
// IndexedDB artifact cache (browser) — wrap a source so the zkey is downloaded once, not per proof.
export { IndexedDbArtifactCache } from './artifact-cache';
