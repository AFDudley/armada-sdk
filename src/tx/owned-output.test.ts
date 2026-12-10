// ABOUTME: REAL end-to-end Groth16 proving test for a plain `transact()` that produces a CONTRACT-OWNED
// ABOUTME: output note (Ruling 6's SDK gap: `AdjudicatorSol.depositFromNote` needs a plain-transact output
// ABOUTME: whose npk nobody's wallet key derives) — spends two real user notes into a wallet change output
// ABOUTME: plus an `ownedNpk`-targeted deposit output, with auto `publicOutputs` disclosure and
// ABOUTME: adaptContract/adaptParams bound via `encodeDepositBinding`, proved against the REAL compiled
// ABOUTME: 2x2 Transact circuit (armada-circuits dev build, zero mocks). Skips if that checkout is absent.

import { describe, it, expect, beforeAll } from 'vitest';
import { AbiCoder, keccak256 } from 'ethers';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { initPoseidonPromise, poseidon, getTokenDataERC20, getTokenDataHash } from '../core/index';
import { deriveKeyset, type Keyset } from '../wallet/derive';
import { LocalSigner } from '../wallet/local-signer';
import { createTransferNote } from '../sync/index';
import { UTXOMerkletree } from '../sync/merkletree';
import { ownedNpk, hashSpendBoundParams, type BuildWitnessParams } from './witness';
import { prove } from './prove';
import { decodeTransact } from './decode';
import { encodeDepositBinding, verifyDepositBinding } from './adapt-params';
import type { ArtifactSet, ArtifactSource, ProverAdapter, Groth16Proof } from '../prover/index';
import { createSnarkjsProver } from '../prover/index';
import type { PlanSummary } from './index';

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as const;
const POOL = '0x00000000000000000000000000000000000000aa' as const;
// The deposit-recognizing contract — `boundParams.adaptContract` AND `ownedNpk`'s owner for the deposit
// output both bind to this address, matching `AdjudicatorSol.ownedNpk`'s `owner = address(this)`.
const ADJUDICATOR = '0x00000000000000000000000000000000000000ad' as const;

// Real compiled armada-circuits Transact(2,2) artifacts — a SIBLING checkout's dev build (never vendored
// into this repo), the only plain (non-owned) shape with a completed Groth16 setup (`final.zkey` +
// `vkey.json`) on this workstation. Skips, rather than fails, when that checkout isn't present.
const BUILD_DIR = '/home/rix/code/git_puller/repos/armada-circuits/.scratch/distinct-wt/build/2x2';
const WASM_PATH = join(BUILD_DIR, 'main_2x2_js', 'main_2x2.wasm');
const ZKEY_PATH = join(BUILD_DIR, 'final.zkey');
const VKEY_PATH = join(BUILD_DIR, 'vkey.json');
const ARTIFACTS_PRESENT = existsSync(WASM_PATH) && existsSync(ZKEY_PATH) && existsSync(VKEY_PATH);

function nToHex(n: bigint): string {
  return n.toString(16).padStart(64, '0');
}

describe.skipIf(!ARTIFACTS_PRESENT)(
  'buildWitness → prove() — a plain transact() with a CONTRACT-OWNED output (AdjudicatorSol.depositFromNote gap)',
  () => {
    let sender: Keyset;
    let signer: LocalSigner;

    beforeAll(async () => {
      await initPoseidonPromise;
      sender = await deriveKeyset(new Uint8Array(32).fill(0x66));
      signer = await LocalSigner.fromRootSecret(new Uint8Array(32).fill(0x66));
    });

    // Loads the real dev-build artifacts directly (this checkout's layout isn't the packaged release
    // flat layout `FilesystemArtifactSource`/`artifactPaths` expect — the wasm sits under the compiler's
    // own `main_2x2_js/` working directory — so this test reads it straight off disk instead).
    function devArtifacts(): ArtifactSource {
      return {
        resolve: async (): Promise<ArtifactSet> => ({
          wasm: new Uint8Array(readFileSync(WASM_PATH)),
          zkey: new Uint8Array(readFileSync(ZKEY_PATH)),
          vkey: JSON.parse(readFileSync(VKEY_PATH, 'utf8')) as object,
        }),
      };
    }

    // Two real wallet-owned input notes (self-shielded: sender is both sender and receiver), inserted
    // into a real depth-16 Poseidon merkletree — spent 300 total into a 250 wallet change output + a
    // 50 contract-owned deposit output (value-conserving, Transact.circom §4).
    async function witnessParams(): Promise<BuildWitnessParams> {
      const tokenData = getTokenDataERC20(USDC);
      const tree = new UTXOMerkletree();
      const inputValues = [100n, 200n];
      const notes = inputValues.map((value) =>
        createTransferNote({
          receiverAddressData: { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey },
          senderAddressData: { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey },
          value,
          tokenData,
        }),
      );
      for (const note of notes) tree.insert(nToHex(note.hash));

      const inputs = notes.map((note, i) => ({
        random: note.random,
        value: note.value,
        position: i,
        merkleProofElements: tree.merkleProof(i).elements.map((e) => BigInt(`0x${e}`)),
      }));

      const channelId = `0x${'ab'.repeat(32)}` as const;
      const expectedHeld = 0n;
      const depositRandom = 0x0ddn;
      const depositValue = 50n;
      const changeValue = 250n;

      const summary: PlanSummary = { tokenAddress: USDC, inputTotal: 300n, outputs: [], changeValue };
      return {
        inputs,
        outputs: [
          { receiverAddress: sender.shieldedAddress, value: changeValue },
          { kind: 'contractOwned', owner: ADJUDICATOR, random: depositRandom, value: depositValue },
        ],
        tokenAddress: USDC,
        sender: {
          masterPublicKey: sender.masterPublicKey,
          viewingPublicKey: sender.viewingPublicKey,
          viewingPrivateKey: sender.viewingPrivateKey,
          nullifyingKey: sender.nullifyingKey,
          spendingPublicKey: sender.spendingPublicKey,
          senderAddress: sender.shieldedAddress,
        },
        signer,
        summary,
        merkleRoot: BigInt(`0x${tree.root()}`),
        treeNumber: 0,
        chainType: 0,
        chainId: 31337,
        adaptContract: ADJUDICATOR,
        adaptParams: encodeDepositBinding(channelId, expectedHeld),
      };
    }

    it(
      'proves and verifies a REAL Groth16 proof against the compiled 2x2 circuit, and the deposit output discloses cleanly',
      async () => {
        const tokenData = getTokenDataERC20(USDC);
        const tokenHash = getTokenDataHash(tokenData);
        const artifacts = devArtifacts();
        const prover: ProverAdapter = createSnarkjsProver();
        try {
          const params = await witnessParams();
          const handle = await prove({ witness: params, artifacts, prover, poolAddress: POOL });

          // handle.isValid is true only once prove()'s OWN self-check ran `prover.verify` (real
          // `snarkjs.groth16.verify`) against the public signals its calldata encodes — a corrupted
          // witness/circuit mismatch would have thrown ProofVerificationError before we get here.
          expect(handle.isValid).toBe(true);
          const tx = handle.toTransactionData();

          // Explicit, independent re-verification (not just trusting prove()'s internal self-check):
          // resolve the SAME artifacts again and call the prover's `verify()` — a thin wrapper over the
          // real `snarkjs.groth16.verify` — against the calldata's own public signals.
          const resolved = await artifacts.resolve({ nullifiers: 2, commitments: 2 });
          const boundParamsHash = hashSpendBoundParams(tx.boundParams, tx.boundParams.commitmentCiphertext);
          const publicSignals = [tx.merkleRoot, boundParamsHash, ...tx.nullifiers, ...tx.commitments];
          const reverified = await prover.verify(tx.proof as Groth16Proof, publicSignals, resolved.vkey);
          expect(reverified).toBe(true);

          const calldata = handle.toTransactCalldata();
          const [decoded] = decodeTransact(calldata.data);
          expect(decoded).toBeDefined();

          // adaptContract/adaptParams bind this proof to AdjudicatorSol.depositFromNote's channel/held check.
          expect(decoded!.boundParams.adaptContract.toLowerCase()).toBe(ADJUDICATOR.toLowerCase());
          expect(verifyDepositBinding(decoded!.boundParams.adaptParams, `0x${'ab'.repeat(32)}`, 0n)).toBe(true);

          // Exactly one disclosed public output — the deposit note — and it's the contract-owned npk,
          // NOT derived from any wallet's masterPublicKey.
          expect(decoded!.boundParams.publicOutputs).toHaveLength(1);
          const disclosed = decoded!.boundParams.publicOutputs[0]!;
          const expectedNpk = ownedNpk(ADJUDICATOR, 0x0ddn);
          expect(disclosed.npk).toBe(expectedNpk);
          expect(disclosed.tokenType).toBe(0);
          expect(disclosed.tokenAddress.toLowerCase()).toBe(USDC.toLowerCase());
          expect(disclosed.value).toBe(50n);

          // PoolSol's own validateCiphertextCount (plain transact(), unshield == none) requires
          // commitmentCiphertext.length == commitments.length UNCONDITIONALLY -- even the
          // contract-owned (disclosed) deposit note needs a ciphertext slot, or a real PoolSol
          // would revert ciphertextCountMismatch() on this exact proof.
          expect(decoded!.commitmentCiphertexts).toHaveLength(2);
          // The disclosed CommitmentPreimage hashes via PoseidonT4(npk, token, value) — TransactNote's
          // 3-ary Poseidon commitment formula — to the EXACT output commitment in commitmentsOut. Wallet
          // outputs are emitted first (index 0, the 250-value change note), so the deposit note is index 1.
          const recomputedCommitment = poseidon([disclosed.npk, BigInt(`0x${tokenHash}`), disclosed.value]);
          expect(decoded!.commitments).toHaveLength(2);
          expect(decoded!.commitments[1]).toBe(recomputedCommitment);

          // Deterministic calldata (Groth16 proving is randomized; the ABI encoding is not).
          expect(handle.toTransactCalldata()).toEqual(calldata);
        } finally {
          await prover.close();
        }
      },
      60_000,
    );
  },
);

describe('ownedNpk / encodeDepositBinding — pure, run unconditionally (no circuit artifacts needed)', () => {
  beforeAll(async () => {
    await initPoseidonPromise;
  });

  it('ownedNpk(owner, random) is Poseidon([uint256(owner), random]) — matches AdjudicatorSol.ownedNpk', () => {
    const owner = '0x00000000000000000000000000000000000000ad' as const;
    const random = 0x0ddn;
    expect(ownedNpk(owner, random)).toBe(poseidon([BigInt(owner), random]));
    // Different owners/randoms never collide for these small, distinct inputs.
    expect(ownedNpk(owner, random)).not.toBe(ownedNpk(owner, random + 1n));
    expect(ownedNpk(owner, random)).not.toBe(ownedNpk('0x00000000000000000000000000000000000000ae', random));
  });

  it('encodeDepositBinding/verifyDepositBinding match AdjudicatorSol.depositBindingOf (keccak256(abi.encode(channelId, expectedHeld)), no domain tag)', () => {
    const channelId = `0x${'ab'.repeat(32)}` as const;
    const expectedHeld = 123n;
    const coder = AbiCoder.defaultAbiCoder();
    const expected = keccak256(coder.encode(['bytes32', 'uint256'], [channelId, expectedHeld])) as `0x${string}`;
    const bound = encodeDepositBinding(channelId, expectedHeld);
    expect(bound).toBe(expected);
    expect(verifyDepositBinding(bound, channelId, expectedHeld)).toBe(true);
    expect(verifyDepositBinding(bound, channelId, expectedHeld + 1n)).toBe(false);
  });
});
