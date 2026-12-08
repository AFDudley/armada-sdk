// ABOUTME: Structural tests for buildWitness (§4.6) — validates the computable invariants: nullifiers,
// ABOUTME: commitments, fee-first output ciphertexts, and the EdDSA spend-auth signature over the digest.

import { AbiCoder } from 'ethers';
import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import {
  initPoseidonPromise, poseidon, verifyEDDSA, TransactNote,
  getTokenDataERC20, getTokenDataHash, OutputType,
} from '../core/index';
import { deriveKeyset, type Keyset } from '../wallet/derive';
import { LocalSigner } from '../wallet/local-signer';
import { UTXOMerkletree } from '../sync/merkletree';
import { createTransferNote, tryDecryptCommitment, tryDecryptSentCommitment, type CommitmentCiphertextV2 } from '../sync/index';
import { buildWitness, computeSpendIntentDigest, hashSpendBoundParams, type WitnessInput, type WitnessSenderContext } from './witness';
import type { SpendSigner, SpendSignRequest, EddsaSignature } from '../wallet/index';
import type { PlanSummary, CctpBinding } from './index';

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as const;
const nToHex = (n: bigint): string => n.toString(16).padStart(64, '0');

describe('buildWitness (§4.6)', () => {
  let sender: Keyset;
  let recipient: Keyset;
  let broadcaster: Keyset;
  let signer: LocalSigner;
  let tokenData: ReturnType<typeof getTokenDataERC20>;

  beforeAll(async () => {
    await initPoseidonPromise;
    sender = await deriveKeyset(new Uint8Array(32).fill(0x11));
    recipient = await deriveKeyset(new Uint8Array(32).fill(0x22));
    broadcaster = await deriveKeyset(new Uint8Array(32).fill(0x33));
    signer = await LocalSigner.fromRootSecret(new Uint8Array(32).fill(0x11));
    tokenData = getTokenDataERC20(USDC);
  });

  // A spendable input note owned by the sender, inserted into a fresh tree at position 0.
  async function makeInput(value: bigint): Promise<{ input: WitnessInput; merkleRoot: bigint }> {
    const note = createTransferNote({
      receiverAddressData: { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey },
      senderAddressData: { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey },
      value, tokenData,
    });
    const tree = new UTXOMerkletree();
    tree.insert(nToHex(note.hash));
    const proof = tree.merkleProof(0);
    return {
      input: { random: note.random, value, position: 0, merkleProofElements: proof.elements.map((e) => BigInt(`0x${e.startsWith('0x') ? e.slice(2) : e}`)) },
      merkleRoot: BigInt(`0x${tree.root()}`),
    };
  }

  const senderCtx = (): WitnessSenderContext => ({
    masterPublicKey: sender.masterPublicKey,
    viewingPublicKey: sender.viewingPublicKey,
    viewingPrivateKey: sender.viewingPrivateKey,
    nullifyingKey: sender.nullifyingKey,
    spendingPublicKey: sender.spendingPublicKey,
    senderAddress: sender.shieldedAddress,
  });
  const summary: PlanSummary = { tokenAddress: USDC, inputTotal: 10n, outputs: [], changeValue: 0n };

  it('assembles a valid witness: nullifiers, commitments, fee-first ciphertexts, verified signature', async () => {
    const { input, merkleRoot } = await makeInput(10n);
    const built = await buildWitness({
      inputs: [input],
      // Fee-first ordering (Spike 2): broadcaster fee, then recipient, then change back to sender.
      outputs: [
        { receiverAddress: broadcaster.shieldedAddress, value: 1n },
        { receiverAddress: recipient.shieldedAddress, value: 6n },
        { receiverAddress: sender.shieldedAddress, value: 3n },
      ],
      tokenAddress: USDC, sender: senderCtx(), signer, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
    });

    // Shape + nullifier.
    expect(built.shape).toEqual({ nullifiers: 1, commitments: 3 });
    expect(built.publicInputs.nullifiers).toEqual([TransactNote.getNullifier(sender.nullifyingKey, 0)]);
    expect(built.publicInputs.commitmentsOut).toHaveLength(3);

    // Formatted circuit inputs have the right shapes.
    const fi = built.formattedInputs;
    expect(fi.randomIn).toHaveLength(1);
    expect(fi.valueIn).toEqual([10n]);
    expect(fi.npkOut).toHaveLength(3);
    expect(fi.valueOut).toEqual([1n, 6n, 3n]); // fee, recipient, change — in order
    expect(fi.signature).toHaveLength(3);
    expect(fi.token).toBe(BigInt(`0x${getTokenDataHash(tokenData)}`));
    expect(fi.pathElements.length).toBeGreaterThan(0);

    // The spend-auth signature must verify against the digest and the sender's spending public key.
    const message = poseidon([built.publicInputs.merkleRoot, built.publicInputs.boundParamsHash, ...built.publicInputs.nullifiers, ...built.publicInputs.commitmentsOut]);
    const ok = verifyEDDSA(message, { R8: [fi.signature[0], fi.signature[1]], S: fi.signature[2] }, sender.spendingPublicKey);
    expect(ok).toBe(true);
  });

  it('hands the signer a context from which it can recompute the signed digest (M2, SPEC §4.2.1)', async () => {
    // WHY: a policy/external signer must be able to verify that `message` corresponds to the
    // human-inspectable context it approved — otherwise a compromised host could pair a benign context
    // with a malicious digest. computeSpendIntentDigest(context) === message closes that gap.
    const captured: SpendSignRequest[] = [];
    const capturingSigner: SpendSigner = {
      getSpendingPublicKey: () => signer.getSpendingPublicKey(),
      signBatch: async (reqs): Promise<EddsaSignature[]> => { captured.push(...reqs); return signer.signBatch(reqs); },
    };
    const { input, merkleRoot } = await makeInput(10n);
    const cctp: CctpBinding = { kind: 'cctp', recipient: `0x${'ab'.repeat(20)}`, destDomain: 3, maxFee: 500n };
    const built = await buildWitness({
      inputs: [input],
      outputs: [{ receiverAddress: broadcaster.shieldedAddress, value: 1n }],
      tokenAddress: USDC, sender: senderCtx(), signer: capturingSigner, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
      unshield: 1, unshieldOutput: { recipient: `0x${'ab'.repeat(20)}`, value: 9n },
      adaptContract: `0x${'cd'.repeat(20)}`, adaptParams: `0x${'ab'.repeat(32)}`, decodedAdaptParams: cctp,
    });

    expect(captured).toHaveLength(1);
    const req = captured[0]!;
    // The signer can recompute the digest it signed purely from the context it was shown.
    expect(computeSpendIntentDigest(req.context)).toBe(req.message);
    // And that digest is exactly what the witness proves against.
    expect(req.message).toBe(
      poseidon([built.publicInputs.merkleRoot, built.publicInputs.boundParamsHash, ...built.publicInputs.nullifiers, ...built.publicInputs.commitmentsOut]),
    );
    // The decoded cross-chain destination is inspectable in the context (not just the one-way keccak).
    expect(req.context.boundParams.decodedAdaptParams).toEqual(cctp);
  });

  it('appends the unshield as the LAST commitment — npk = recipient, no ciphertext (public output)', async () => {
    // WHY: the engine pushes UnshieldNoteERC20 (npk=recipient) as the last output and its hash is the
    // last commitmentsOut; it has no commitmentCiphertext (it's public). A wrong npk / an extra
    // ciphertext / wrong ordering makes the proof revert on-chain — pin all three deterministically.
    const { input, merkleRoot } = await makeInput(10n);
    const recipient = '0x1111111111111111111111111111111111111111' as const;
    const built = await buildWitness({
      inputs: [input],
      outputs: [{ receiverAddress: broadcaster.shieldedAddress, value: 1n }], // shielded fee only
      tokenAddress: USDC, sender: senderCtx(), signer, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
      unshield: 1,
      unshieldOutput: { recipient, value: 5n },
    });
    const fi = built.formattedInputs;
    // fee (shielded) + unshield (public) = 2 commitments; unshield is LAST.
    expect(built.shape.commitments).toBe(2);
    expect(built.publicInputs.commitmentsOut).toHaveLength(2);
    expect(fi.npkOut).toHaveLength(2);
    expect(fi.npkOut[fi.npkOut.length - 1]).toBe(BigInt(recipient)); // unshield npk = recipient address
    expect(fi.valueOut).toEqual([1n, 5n]); // fee, unshield
    // Ciphertexts cover ONLY the internal (shielded) output — the unshield carries none.
    expect(built.boundParams.commitmentCiphertext).toHaveLength(1);
    expect(built.boundParams.unshield).toBe(1);
  });

  it('fee note (first output) decrypts to the broadcaster; recipient note to the recipient', async () => {
    const { input, merkleRoot } = await makeInput(10n);
    const built = await buildWitness({
      inputs: [input],
      outputs: [
        { receiverAddress: broadcaster.shieldedAddress, value: 1n },
        { receiverAddress: recipient.shieldedAddress, value: 6n },
        { receiverAddress: sender.shieldedAddress, value: 3n },
      ],
      tokenAddress: USDC, sender: senderCtx(), signer, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
    });

    const getter = { getTokenDataFromHash: async () => tokenData };
    const feeNote = await tryDecryptCommitment(
      built.boundParams.commitmentCiphertext[0]!,
      { addressData: { masterPublicKey: broadcaster.masterPublicKey, viewingPublicKey: broadcaster.viewingPublicKey }, viewingPrivateKey: broadcaster.viewingPrivateKey },
      getter,
    );
    expect(feeNote?.value).toBe(1n); // broadcaster fee is the FIRST output

    const recvNote = await tryDecryptCommitment(
      built.boundParams.commitmentCiphertext[1]!,
      { addressData: { masterPublicKey: recipient.masterPublicKey, viewingPublicKey: recipient.viewingPublicKey }, viewingPrivateKey: recipient.viewingPrivateKey },
      getter,
    );
    expect(recvNote?.value).toBe(6n);
  });

  it('round-trips each output\'s OutputType to the author via annotation data', async () => {
    // WHY: the outputType is the ONLY sender-side signal separating the broadcaster fee and our own
    // change from a genuine recipient transfer. It travels on-chain inside annotationData, encrypted to
    // the author's own viewing key — if buildWitness drops it, reconstructed send history reports the
    // fee and the change as recipients and never surfaces the broadcaster fee.
    const { input, merkleRoot } = await makeInput(10n);
    const built = await buildWitness({
      inputs: [input],
      outputs: [
        { receiverAddress: broadcaster.shieldedAddress, value: 1n, outputType: OutputType.BroadcasterFee },
        { receiverAddress: recipient.shieldedAddress, value: 6n, outputType: OutputType.Transfer },
        { receiverAddress: sender.shieldedAddress, value: 3n, outputType: OutputType.Change },
      ],
      tokenAddress: USDC, sender: senderCtx(), signer, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
    });

    const getter = { getTokenDataFromHash: async () => tokenData };
    const senderKeys = {
      addressData: { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey },
      viewingPrivateKey: sender.viewingPrivateKey,
    };
    const recovered = await Promise.all(
      built.boundParams.commitmentCiphertext.map((c) => tryDecryptSentCommitment(c, senderKeys, getter)),
    );
    expect(recovered.map((n) => n?.value)).toEqual([1n, 6n, 3n]);
    expect(recovered.map((n) => n?.outputType)).toEqual([
      OutputType.BroadcasterFee, // 1
      OutputType.Transfer, // 0
      OutputType.Change, // 2
    ]);
  });

  it('defaults an untyped output to OutputType.Transfer', async () => {
    // WHY: outputType is optional on WitnessOutputRequest — callers that omit it must keep the
    // pre-existing behaviour of tagging every output a plain transfer.
    const { input, merkleRoot } = await makeInput(10n);
    const built = await buildWitness({
      inputs: [input],
      outputs: [{ receiverAddress: recipient.shieldedAddress, value: 10n }],
      tokenAddress: USDC, sender: senderCtx(), signer, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
    });
    const note = await tryDecryptSentCommitment(
      built.boundParams.commitmentCiphertext[0]!,
      { addressData: { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey }, viewingPrivateKey: sender.viewingPrivateKey },
      { getTokenDataFromHash: async () => tokenData },
    );
    expect(note?.outputType).toBe(OutputType.Transfer);
  });

  it('produces a bound-params hash reduced into the SNARK field', async () => {
    const { input, merkleRoot } = await makeInput(5n);
    const built = await buildWitness({
      inputs: [input],
      outputs: [{ receiverAddress: recipient.shieldedAddress, value: 5n }],
      tokenAddress: USDC, sender: senderCtx(), signer, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
    });
    const SNARK_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    expect(built.publicInputs.boundParamsHash).toBeLessThan(SNARK_PRIME);
    expect(built.publicInputs.boundParamsHash).toBeGreaterThan(0n);
  });

  it('hashes minGasPrice as uint72 (Charter PoolSol.sol), not the legacy Railgun uint48 — a value \u2265 2^48 overflows the old width', async () => {
    const BIG_MIN_GAS_PRICE = 1n << 50n; // > 2^48 - 1, the legacy Railgun uint48 ceiling
    const { input, merkleRoot } = await makeInput(5n);
    const built = await buildWitness({
      inputs: [input],
      outputs: [{ receiverAddress: recipient.shieldedAddress, value: 5n }],
      tokenAddress: USDC, sender: senderCtx(), signer, summary,
      merkleRoot, treeNumber: 0, chainType: 0, chainId: 31337,
      minGasPrice: BIG_MIN_GAS_PRICE,
    });
    const SNARK_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    // The SDK's hasher (Charter's `uint72 minGasPrice`, IArmadaPool.sol) encodes the full value and
    // reduces cleanly into the field — nothing overflows, nothing truncates.
    expect(built.publicInputs.boundParamsHash).toBeLessThan(SNARK_PRIME);
    expect(built.publicInputs.boundParamsHash).toBeGreaterThan(0n);
    expect(built.boundParams.minGasPrice).toBe(BIG_MIN_GAS_PRICE);

    // The legacy stock-Railgun ABI shape (`uint48 minGasPrice`) cannot represent this value AT ALL —
    // ethers' AbiCoder throws a numeric-overflow error encoding it. This is the concrete proof that
    // uint72 is a genuinely WIDER field, not just a type-level relabeling: a minGasPrice this large
    // would have reverted under the original uint48 encoding this fork replaced (witness.ts's
    // `BOUND_PARAMS_CORE_ABI_TYPE` comment), rather than silently producing a different-but-valid hash.
    const LEGACY_UINT48_ABI_TYPE =
      'tuple(uint16 treeNumber, uint48 minGasPrice, uint8 unshield, uint64 chainID, address adaptContract, bytes32 adaptParams)';
    expect(() =>
      AbiCoder.defaultAbiCoder().encode(
        [LEGACY_UINT48_ABI_TYPE],
        [{
          treeNumber: 0,
          minGasPrice: BIG_MIN_GAS_PRICE,
          unshield: 0,
          chainID: 31337n,
          adaptContract: '0x0000000000000000000000000000000000000000',
          adaptParams: `0x${'00'.repeat(32)}`,
        }],
      ),
    ).toThrow(/out-of-bounds/i);
  });
});

/**
 * `hashSpendBoundParams`/`hashBoundParamsCore` (ars-04d task 4) against the REAL captured Railgun
 * on-chain vector (`test/vectors/boundparams-hash-vectors.json`, an independent oracle this repo does
 * not generate — see `differential.test.ts`'s `hashBoundParamsV2` cross-check of the same fixture).
 * `BoundParamsCore` is the identical 7-field shape in both the legacy stock hasher and this repo's
 * Charter 9-field `BoundParams` (only `minGasPrice`'s width widened, uint48→uint72 — immaterial for a
 * value of 0), so a 9-field `DecodedBoundParams` carrying the SAME core fields PLUS a non-zero
 * `ownerField` and a non-empty `publicOutputs` (the P2a additions) must hash to the SAME recorded value:
 * proof those two fields are excluded from the hash exactly as `PoolContract.lean`'s `boundParamsHash`
 * requires, not just when they happen to be zero/empty.
 */
describe('hashSpendBoundParams — 9-field Charter BoundParams vs the real captured vector (ars-04d)', () => {
  const fixturePath = fileURLToPath(new URL('../../test/vectors/boundparams-hash-vectors.json', import.meta.url));
  const fixture = JSON.parse(readFileSync(fixturePath, 'utf8')) as {
    vectors: Array<{
      boundParams: {
        treeNumber: number; minGasPrice: string; unshield: number; chainID: string;
        adaptContract: string; adaptParams: string;
        commitmentCiphertext: Array<{
          ciphertext: string[]; blindedSenderViewingKey: string; blindedReceiverViewingKey: string;
          annotationData: string; memo: string;
        }>;
      };
      boundParamsHash: string;
    }>;
  };

  for (const [i, v] of fixture.vectors.entries()) {
    it(`vector ${i}: real-vector hash is unchanged by a nonzero ownerField + nonempty publicOutputs`, () => {
      const ciphertexts: CommitmentCiphertextV2[] = v.boundParams.commitmentCiphertext.map((c) => ({
        ciphertext: c.ciphertext,
        blindedSenderViewingKey: Uint8Array.from(Buffer.from(c.blindedSenderViewingKey.slice(2), 'hex')),
        blindedReceiverViewingKey: Uint8Array.from(Buffer.from(c.blindedReceiverViewingKey.slice(2), 'hex')),
        memo: c.memo,
        annotationData: c.annotationData,
      }));
      const boundParams = {
        treeNumber: v.boundParams.treeNumber,
        minGasPrice: BigInt(v.boundParams.minGasPrice),
        unshield: v.boundParams.unshield,
        chainID: BigInt(v.boundParams.chainID),
        adaptContract: v.boundParams.adaptContract as `0x${string}`,
        adaptParams: v.boundParams.adaptParams as `0x${string}`,
        // P2a additions — absent from the vector (pre-dates P2a) and from `BoundParamsCore`'s hash input;
        // present here with REAL nonzero/nonempty values to prove they don't perturb the recorded hash.
        ownerField: `0x${'2a'.repeat(32)}` as `0x${string}`,
        publicOutputs: [{ npk: 1n, tokenType: 0, tokenAddress: '0x0000000000000000000000000000000000000001' as `0x${string}`, tokenSubID: 0n, value: 1n }],
      };
      expect(hashSpendBoundParams(boundParams, ciphertexts)).toBe(BigInt(v.boundParamsHash));
    });
  }
});
