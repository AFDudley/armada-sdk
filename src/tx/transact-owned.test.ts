// ABOUTME: REAL end-to-end Groth16 proving test for TransactOwned (P2a contract-owned-spend) — builds a
// ABOUTME: witness via buildOwnedWitness, proves + verifies against REAL compiled armada-circuits 1x2_owned
// ABOUTME: artifacts (feat/owned-transact-align @ ade636f), and checks the N+M+3 public-signal layout +
// ABOUTME: deterministic transactOwned() calldata encoding. Skips if that sibling checkout/build is absent.

import { describe, it, expect, beforeAll } from 'vitest';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { initPoseidonPromise, poseidon, getTokenDataERC20, getTokenDataHash, TransactNote } from '../core/index';
import { deriveKeyset, type Keyset } from '../wallet/derive';
import { UTXOMerkletree } from '../sync/merkletree';
import { buildOwnedWitness, type BuildOwnedWitnessParams } from './witness';
import { proveOwnedTransaction, type ProveOwnedParams } from './prove';
import { buildTransactOwnedCalldata } from './serialize';
import { decodeTransact } from './decode';
import { FilesystemArtifactSource } from '../node/index';
import { createSnarkjsProver, type CircuitShape } from '../prover/index';
import type { PlanSummary } from './index';

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as const;
const POOL = '0x00000000000000000000000000000000000000aa' as const;

// Real compiled armada-circuits artifacts (feat/owned-transact-align @ ade636f) — a SIBLING checkout's
// build/ directory, never vendored into this repo (dev Groth16 setup artifacts). The whole suite skips,
// rather than failing, when that checkout/build isn't present (e.g. CI without it).
const CIRCUITS_BUILD_DIR = '/home/rix/code/git_puller/repos/armada-circuits/.worktrees/feat-owned-transact-align/build';
const SHAPE_NAME = '1x2_owned'; // N=1, M=2 — armada-circuits' OWNED_SHAPES (tests/lib/owned-circuit.js)
const ARTIFACTS_PRESENT = existsSync(join(CIRCUITS_BUILD_DIR, SHAPE_NAME, 'final.zkey'));

// The P2a contract-owned-spend authorization field — `uint256(uint160(owner))`, a 20-byte address
// zero-padded to 32 bytes (TransactOwned.circom's doc comment; ITransactModule.sol checks this against
// `msg.sender`).
const OWNER_FIELD = `0x${'00'.repeat(12)}${'ab'.repeat(20)}` as const;

describe.skipIf(!ARTIFACTS_PRESENT)(
  'proveOwnedTransaction — real Groth16 proving against armada-circuits 1x2_owned (TransactOwned)',
  () => {
    let owner: Keyset; // supplies the output-note ciphertext identity only — NOT spend authorization
    let recipient: Keyset;

    beforeAll(async () => {
      await initPoseidonPromise;
      owner = await deriveKeyset(new Uint8Array(32).fill(0x44));
      recipient = await deriveKeyset(new Uint8Array(32).fill(0x55));
    });

    // Builds one real owned witness: a single input note at `npk = Poseidon(ownerField, random)`
    // (TransactOwned.circom §1a), inserted into a real depth-16 Poseidon merkletree (the SAME
    // UTXOMerkletree/MerkleTreeProof gadget the ordinary Transact circuit tests use), spent to two
    // outputs that conserve value (§3).
    async function witnessParams(): Promise<BuildOwnedWitnessParams> {
      const tokenData = getTokenDataERC20(USDC);
      const tokenHash = getTokenDataHash(tokenData);
      const random = '42'.repeat(16); // 16-byte note random
      const npk = poseidon([BigInt(OWNER_FIELD), BigInt(`0x${random}`)]);
      const leaf = TransactNote.getHash(npk, tokenHash, 1000n);

      const tree = new UTXOMerkletree();
      tree.insert(leaf.toString(16).padStart(64, '0'));
      const proof = tree.merkleProof(0);

      const summary: PlanSummary = { tokenAddress: USDC, inputTotal: 1000n, outputs: [], changeValue: 0n };
      return {
        inputs: [
          {
            random,
            value: 1000n,
            position: 0,
            merkleProofElements: proof.elements.map((e) => BigInt(`0x${e}`)),
          },
        ],
        outputs: [
          { receiverAddress: recipient.shieldedAddress, value: 700n },
          { receiverAddress: owner.shieldedAddress, value: 300n },
        ],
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

    it('builds a witness with the exact circuit signal shapes (N=1, M=2)', async () => {
      const built = await buildOwnedWitness(await witnessParams());
      expect(built.shape).toEqual({ nullifiers: 1, commitments: 2, owned: true });
      expect(built.formattedInputs.nullifiers).toHaveLength(1);
      expect(built.formattedInputs.commitmentsOut).toHaveLength(2);
      expect(built.formattedInputs.randomIn).toHaveLength(1);
      expect(built.formattedInputs.valueIn).toHaveLength(1);
      expect(built.formattedInputs.pathElements).toHaveLength(16); // N * depth(16)
      expect(built.formattedInputs.leavesIndices).toHaveLength(1);
      expect(built.formattedInputs.npkOut).toHaveLength(2);
      expect(built.formattedInputs.valueOut).toHaveLength(2);
      // Value conservation — the circuit's §3 constraint (sum(in) === sum(out)).
      expect(built.formattedInputs.valueIn.reduce((a, b) => a + b, 0n)).toBe(
        built.formattedInputs.valueOut.reduce((a, b) => a + b, 0n),
      );
    });

    it("lands public signals on EXACTLY N+M+3 (TransactOwned.circom's public-signal-layout note)", async () => {
      const built = await buildOwnedWitness(await witnessParams());
      const { merkleRoot, boundParamsHash, nullifiers, commitmentsOut, ownerField } = built.publicInputs;
      const publicSignals = [merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut, ownerField];
      expect(publicSignals).toHaveLength(1 + 2 + 3); // N=1, M=2
    });

    it(
      'proves and verifies a REAL Groth16 proof against the compiled 1x2_owned circuit, and encodes transactOwned() calldata deterministically',
      async () => {
        const shape: CircuitShape = { nullifiers: 1, commitments: 2, owned: true };
        const artifacts = new FilesystemArtifactSource(CIRCUITS_BUILD_DIR, { dangerouslySkipIntegrity: true });
        const prover = createSnarkjsProver();
        try {
          // Sanity: the shape resolves to the directory this test actually points at (1x2_owned).
          const resolved = await artifacts.resolve(shape);
          expect(resolved.wasm.length).toBeGreaterThan(0);
          expect(resolved.zkey.length).toBeGreaterThan(0);

          const params: ProveOwnedParams = {
            witness: await witnessParams(),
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
  },
);
