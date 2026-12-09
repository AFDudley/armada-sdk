// ABOUTME: REAL end-to-end Groth16 proving test for TransactOwned (P2a contract-owned-spend) — builds
// ABOUTME: witnesses via buildOwnedWitness, proves + verifies against the REAL compiled armada-circuits
// ABOUTME: 32-shape owned matrix (w1-circuits-owned-shapes @ 5f5ef3d, the packaged release layout), checks the
// ABOUTME: N+M+3 public-signal layout + deterministic transactOwned() calldata encoding across both a 1-input
// ABOUTME: and a multi-input shape. Skips if that sibling checkout/release is absent.

import { describe, it, expect, beforeAll } from 'vitest';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { initPoseidonPromise, poseidon, getTokenDataERC20, getTokenDataHash, TransactNote } from '../core/index';
import { deriveKeyset, type Keyset } from '../wallet/derive';
import { UTXOMerkletree } from '../sync/merkletree';
import { buildOwnedWitness, type BuildOwnedWitnessParams } from './witness';
import { proveOwnedTransaction, type ProveOwnedParams } from './prove';
import { buildTransactOwnedCalldata } from './serialize';
import { decodeTransact } from './decode';
import { FilesystemArtifactSource } from '../node/index';
import { createSnarkjsProver, shapeKey, type CircuitShape, type ArtifactManifest } from '../prover/index';
import { isSupportedShape } from './shapes';
import type { PlanSummary } from './index';

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as const;
const POOL = '0x00000000000000000000000000000000000000aa' as const;

// Real compiled armada-circuits artifacts — the PACKAGED Wave-1 release layout (w1-circuits-owned-shapes
// @ 5f5ef3d, scripts/release.sh), a SIBLING checkout's release/ directory, never vendored into this repo
// (dev Groth16 setup artifacts). This is the flat `<shape>/main_<shape>.wasm` layout the SDK's own
// `artifactPaths()` must match (release.sh copies the wasm OUT of the compiler's `main_<shape>_js/`
// working directory specifically so the shipped artifact tree matches armada-sdk's consumption shape —
// its own header comment says so). The whole suite skips, rather than failing, when that checkout/release
// isn't present (e.g. CI without it).
const RELEASE_DIR = '/home/rix/code/git_puller/repos/armada-circuits/.worktrees/w1-circuits-owned-shapes/release/dev-20261209';
const MANIFEST_PATH = join(RELEASE_DIR, 'manifest.json');
const ARTIFACTS_PRESENT = existsSync(MANIFEST_PATH);
const MANIFEST: ArtifactManifest = ARTIFACTS_PRESENT ? (JSON.parse(readFileSync(MANIFEST_PATH, 'utf8')) as ArtifactManifest) : {};

// The P2a contract-owned-spend authorization field — `uint256(uint160(owner))`, a 20-byte address
// zero-padded to 32 bytes (TransactOwned.circom's doc comment; ITransactModule.sol checks this against
// `msg.sender`).
const OWNER_FIELD = `0x${'00'.repeat(12)}${'ab'.repeat(20)}` as const;

describe.skipIf(!ARTIFACTS_PRESENT)(
  'proveOwnedTransaction — real Groth16 proving against the full 32-shape armada-circuits owned matrix (TransactOwned)',
  () => {
    let owner: Keyset; // supplies the output-note ciphertext identity only — NOT spend authorization
    let recipient: Keyset;

    beforeAll(async () => {
      await initPoseidonPromise;
      owner = await deriveKeyset(new Uint8Array(32).fill(0x44));
      recipient = await deriveKeyset(new Uint8Array(32).fill(0x55));
    });

    it('the real Wave-1 release manifest registers all 32 owned shapes (1x1..8x4), and the SDK shape model agrees', () => {
      const keys = Object.keys(MANIFEST);
      expect(keys).toHaveLength(32);
      const supported = new Set(keys);
      for (let n = 1; n <= 8; n += 1) {
        for (let m = 1; m <= 4; m += 1) {
          expect(supported.has(shapeKey({ nullifiers: n, commitments: m, owned: true }))).toBe(true);
          expect(isSupportedShape(supported, n, m)).toBe(false); // isSupportedShape checks the UNOWNED key
        }
      }
    });

    // Builds one real owned witness with N input notes (each `npk = Poseidon(ownerField, random)`,
    // TransactOwned.circom §1a) inserted into a real depth-16 Poseidon merkletree (the SAME
    // UTXOMerkletree/MerkleTreeProof gadget the ordinary Transact circuit tests use), spent to M outputs
    // that conserve value (§3): a value-1 output per extra slot, the remainder on the last output.
    async function witnessParams(n: number, m: number): Promise<BuildOwnedWitnessParams> {
      const tokenData = getTokenDataERC20(USDC);
      const tokenHash = getTokenDataHash(tokenData);
      const tree = new UTXOMerkletree();

      const inputValues = Array.from({ length: n }, (_, i) => 100n * BigInt(i + 1));
      const total = inputValues.reduce((a, b) => a + b, 0n);
      const randoms = Array.from({ length: n }, (_, i) => `${(i + 1).toString(16).padStart(2, '0')}${'ab'.repeat(15)}`);

      for (let i = 0; i < n; i += 1) {
        const npk = poseidon([BigInt(OWNER_FIELD), BigInt(`0x${randoms[i]}`)]);
        const leaf = TransactNote.getHash(npk, tokenHash, inputValues[i]!);
        tree.insert(leaf.toString(16).padStart(64, '0'));
      }

      const inputs = Array.from({ length: n }, (_, i) => ({
        random: randoms[i]!,
        value: inputValues[i]!,
        position: i,
        merkleProofElements: tree.merkleProof(i).elements.map((e) => BigInt(`0x${e}`)),
      }));

      const outputValues = Array.from({ length: m }, (_, i) => (i < m - 1 ? 1n : total - BigInt(m - 1)));
      const outputs = outputValues.map((value, i) => ({
        receiverAddress: i % 2 === 0 ? recipient.shieldedAddress : owner.shieldedAddress,
        value,
      }));

      const summary: PlanSummary = { tokenAddress: USDC, inputTotal: total, outputs: [], changeValue: 0n };
      return {
        inputs,
        outputs,
        tokenAddress: USDC,
        sender: {
          masterPublicKey: owner.masterPublicKey,
          viewingPublicKey: owner.viewingPublicKey,
          viewingPrivateKey: owner.viewingPrivateKey,
          nullifyingKey: owner.nullifyingKey,
          spendingPublicKey: owner.spendingPublicKey,
          senderAddress: owner.shieldedAddress,
        },
        summary,
        merkleRoot: BigInt(`0x${tree.root()}`),
        treeNumber: 0,
        chainType: 0,
        chainId: 31337,
        ownerField: OWNER_FIELD,
      };
    }

    describe.each([
      { n: 1, m: 1 },
      { n: 2, m: 2 },
    ])('shape $n x $m', ({ n, m }) => {
      it(`builds a witness with the exact circuit signal shapes (N=${n}, M=${m})`, async () => {
        const built = await buildOwnedWitness(await witnessParams(n, m));
        expect(built.shape).toEqual({ nullifiers: n, commitments: m, owned: true });
        expect(built.formattedInputs.nullifiers).toHaveLength(n);
        expect(built.formattedInputs.commitmentsOut).toHaveLength(m);
        expect(built.formattedInputs.randomIn).toHaveLength(n);
        expect(built.formattedInputs.valueIn).toHaveLength(n);
        expect(built.formattedInputs.pathElements).toHaveLength(n * 16); // N * depth(16)
        expect(built.formattedInputs.leavesIndices).toHaveLength(n);
        expect(built.formattedInputs.npkOut).toHaveLength(m);
        expect(built.formattedInputs.valueOut).toHaveLength(m);
        // Value conservation — the circuit's §3 constraint (sum(in) === sum(out)).
        expect(built.formattedInputs.valueIn.reduce((a, b) => a + b, 0n)).toBe(
          built.formattedInputs.valueOut.reduce((a, b) => a + b, 0n),
        );
      });

      it(`lands public signals on EXACTLY N+M+3 (TransactOwned.circom's public-signal-layout note)`, async () => {
        const built = await buildOwnedWitness(await witnessParams(n, m));
        const { merkleRoot, boundParamsHash, nullifiers, commitmentsOut, ownerField } = built.publicInputs;
        const publicSignals = [merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut, ownerField];
        expect(publicSignals).toHaveLength(n + m + 3);
      });

      it(
        `proves and verifies a REAL Groth16 proof against the compiled ${n}x${m}_owned circuit (real release artifacts), and encodes transactOwned() calldata deterministically`,
        async () => {
          const shape: CircuitShape = { nullifiers: n, commitments: m, owned: true };
          const artifacts = new FilesystemArtifactSource(RELEASE_DIR, { manifest: MANIFEST });
          const prover = createSnarkjsProver();
          try {
            // Sanity: the shape resolves to the real release layout, with integrity verified against
            // the manifest the circuits build actually emitted (armada-circuits scripts/release.sh).
            const resolved = await artifacts.resolve(shape);
            expect(resolved.wasm.length).toBeGreaterThan(0);
            expect(resolved.zkey.length).toBeGreaterThan(0);

            const params: ProveOwnedParams = {
              witness: await witnessParams(n, m),
              artifacts,
              prover,
              poolAddress: POOL,
            };
            const handle = await proveOwnedTransaction(params);
            expect(handle.isValid).toBe(true);

            const tx = handle.toTransactionData();
            // Deterministic encoding: the SAME TransactionData serializes to byte-identical calldata every
            // time — Groth16 proving is randomized, but the ABI tuple mapping (incl. the on-chain G2 swap)
            // is a pure function of the proof, not re-randomized on each call.
            const calldataA = buildTransactOwnedCalldata([tx], POOL);
            const calldataB = buildTransactOwnedCalldata([tx], POOL);
            expect(calldataA.data).toBe(calldataB.data);
            expect(calldataA).toEqual(handle.toTransactCalldata());

            // Round-trips through the SAME native decoder a verifier/relayer uses (decode.ts) — confirms
            // the calldata carries the real boundParams.ownerField this proof was authorized under, and
            // the exact nullifiers/commitments/root the proof was generated against.
            const [decoded] = decodeTransact(calldataA.data);
            expect(decoded?.boundParams.ownerField.toLowerCase()).toBe(OWNER_FIELD.toLowerCase());
            expect(decoded?.merkleRoot).toBe(tx.merkleRoot);
            expect(decoded?.nullifiers).toEqual(tx.nullifiers);
            expect(decoded?.commitments).toEqual(tx.commitments);
          } finally {
            await prover.close();
          }
        },
        60_000,
      );
    });
  },
);
