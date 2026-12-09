// ABOUTME: Tests for planTransfer (§4.6) — TXO selection, change/fee math, circuit shape, single-tree
// ABOUTME: constraint, fewest-inputs preference, token filtering, and the insufficient-balance error.

import { describe, it, expect } from 'vitest';
import { getTokenDataERC20, getTokenDataHash } from '../core/index';
import type { TXO } from '../sync/index';
import { InsufficientBalanceError, InvalidRequestError, UnsupportedCircuitShapeError } from '../errors';
import { planSpend, planTransfer, planWitnessInputs } from './plan';
import { encodeCctpBinding } from './adapt-params';
import type { Plan } from './index';

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as const;
const DAI = '0x6b175474e89094c44da98b954eedeac495271d0f' as const;
const USDC_HASH = getTokenDataHash(getTokenDataERC20(USDC));
const DAI_HASH = getTokenDataHash(getTokenDataERC20(DAI));

const RECIPIENT = '0zk_recipient';
const BROADCASTER = '0zk_broadcaster';

const txo = (tree: number, value: bigint, tokenHash = USDC_HASH, position = 0): TXO => ({
  tree, position, tokenHash, value, blockNumber: 1, txid: `0x${'ee'.repeat(32)}`, origin: 'transact', random: '00'.repeat(16), notePublicKey: 0n,
});
const roots = new Map<number, bigint>([[0, 111n], [1, 222n]]);

const base = {
  tokenAddress: USDC,
  outputs: [{ toShieldedAddress: RECIPIENT, value: 3n }],
  roots,
  chainID: 31337n,
};

describe('planTransfer (§4.6)', () => {
  it('selects a covering note, computes change, fee output, and shape', () => {
    const plan = planTransfer({
      ...base,
      txos: [txo(0, 6n, USDC_HASH, 0), txo(0, 4n, USDC_HASH, 1)],
      fee: { broadcasterShieldedAddress: BROADCASTER, value: 1n },
    });
    // Largest-first: the single 6-note covers 3+1, so only 1 input.
    expect(plan.shape.nullifiers).toBe(1);
    // commitments = recipient(1) + fee(1) + change(1)
    expect(plan.shape.commitments).toBe(3);
    expect(plan.summary.inputTotal).toBe(6n);
    expect(plan.summary.changeValue).toBe(2n); // 6 - 3 - 1
    expect(plan.summary.outputs).toEqual([{ toShieldedAddress: RECIPIENT, value: 3n, tokenAddress: USDC }]);
    expect(plan.summary.feeOutput).toEqual({ toShieldedAddress: BROADCASTER, value: 1n, tokenAddress: USDC });
    expect(plan.merkleRoot).toBe(111n);
    expect(plan.boundParams.treeNumber).toBe(0);
    expect(plan.boundParams.unshield).toBe(0);
    expect(plan.boundParams.chainID).toBe(31337n);
    expect(plan.boundParams.adaptContract).toBe('0x0000000000000000000000000000000000000000');
    expect(plan.boundParams.adaptParams).toBe(`0x${'00'.repeat(32)}`);
  });

  it('counts the unshield toward the spend target, shape, and boundParams flag', () => {
    const RECIPIENT_EVM = `0x${'ab'.repeat(20)}` as const;
    const plan = planTransfer({
      ...base,
      outputs: [], // pure unshield: no shielded recipients
      txos: [txo(0, 10n)],
      fee: { broadcasterShieldedAddress: BROADCASTER, value: 1n },
      unshield: { recipient: RECIPIENT_EVM, value: 5n },
    });
    // commitments = fee(1) + change(1) + unshield(1)
    expect(plan.shape.commitments).toBe(3);
    expect(plan.shape.nullifiers).toBe(1);
    expect(plan.summary.inputTotal).toBe(10n);
    expect(plan.summary.changeValue).toBe(4n); // 10 - 5 unshield - 1 fee
    expect(plan.summary.unshield).toEqual({ recipient: RECIPIENT_EVM, value: 5n });
    expect(plan.summary.outputs).toEqual([]);
    expect(plan.boundParams.unshield).toBe(1); // UNSHIELD flag
  });

  it('never builds boundParams.unshield = 2 (redirect) — PoolSol.sol reverts on it (redirectUnsupported, deferred)', () => {
    const RECIPIENT_EVM = `0x${'ab'.repeat(20)}` as const;
    const plain = planTransfer({ ...base, txos: [txo(0, 6n)], fee: { broadcasterShieldedAddress: BROADCASTER, value: 1n } });
    const unshielded = planTransfer({
      ...base,
      outputs: [],
      txos: [txo(0, 10n)],
      fee: { broadcasterShieldedAddress: BROADCASTER, value: 1n },
      unshield: { recipient: RECIPIENT_EVM, value: 5n },
    });
    expect([plain.boundParams.unshield, unshielded.boundParams.unshield]).toEqual([0, 1]);
  });

  it('binds unshield.adaptParams into boundParams.adaptParams (cross-chain CCTP binding); adaptContract stays zero', () => {
    const RECIPIENT_EVM = `0x${'ab'.repeat(20)}` as const;
    const BINDING = `0x${'cd'.repeat(32)}` as const; // e.g. encodeCctpBinding(finalRecipient, domain, maxFee)
    const plan = planTransfer({
      ...base,
      outputs: [],
      txos: [txo(0, 5n)],
      unshield: { recipient: RECIPIENT_EVM, value: 5n, adaptParams: BINDING },
    });
    expect(plan.boundParams.adaptParams).toBe(BINDING);
    expect(plan.boundParams.adaptContract).toBe('0x0000000000000000000000000000000000000000');
    expect(plan.boundParams.unshield).toBe(1);
  });

  it('surfaces a matching decoded CCTP binding on boundParams.decodedAdaptParams, rejects a mismatch (M2)', () => {
    const RECIPIENT_EVM = `0x${'ab'.repeat(20)}` as const;
    const binding = { kind: 'cctp' as const, recipient: RECIPIENT_EVM, destDomain: 3, maxFee: 1n };
    const adaptParams = encodeCctpBinding(binding.recipient, binding.destDomain, binding.maxFee);
    const plan = planTransfer({
      ...base,
      outputs: [],
      txos: [txo(0, 5n)],
      unshield: { recipient: RECIPIENT_EVM, value: 5n, adaptParams, adaptBinding: binding },
    });
    expect(plan.boundParams.decodedAdaptParams).toEqual(binding);

    // A binding that does not encode to the committed adaptParams is rejected (the signer would otherwise
    // inspect a destination the proof doesn't bind).
    expect(() =>
      planTransfer({
        ...base, outputs: [], txos: [txo(0, 5n)],
        unshield: { recipient: RECIPIENT_EVM, value: 5n, adaptParams, adaptBinding: { ...binding, destDomain: 9 } },
      }),
    ).toThrow(/does not match/);
  });

  describe('unshield shapes the pool rejects on-chain (#134)', () => {
    // WHY: the pool reverts these after ~30s of proving (and a relayer gas-estimate failure). The planner
    // must refuse them up front, so no caller can build a proof that is dead on arrival.
    const RECIPIENT_EVM = `0x${'ab'.repeat(20)}` as const;
    const FEE = { broadcasterShieldedAddress: BROADCASTER, value: 2n };

    it('rejects a zero-value unshield, even when a fee note makes the spend positive ("Invalid Unshield Value")', () => {
      const params = { ...base, outputs: [], txos: [txo(0, 10n)], fee: FEE, unshield: { recipient: RECIPIENT_EVM, value: 0n } };
      expect(() => planTransfer(params)).toThrow(InvalidRequestError);
      expect(() => planSpend(params)).toThrow(/unshield value must be positive/);
    });

    it('rejects a cross-chain unshield whose CCTP maxFee is not strictly below its value ("maxFee must be below amount")', () => {
      const bound = (maxFee: bigint) => {
        const binding = { kind: 'cctp' as const, recipient: RECIPIENT_EVM, destDomain: 3, maxFee };
        const adaptParams = encodeCctpBinding(binding.recipient, binding.destDomain, binding.maxFee);
        return { ...base, outputs: [], txos: [txo(0, 10n)], unshield: { recipient: RECIPIENT_EVM, value: 5n, adaptParams, adaptBinding: binding } };
      };
      expect(() => planTransfer(bound(5n))).toThrow(InvalidRequestError); // equal: rejected (strict)
      expect(() => planSpend(bound(9n))).toThrow(/maxFee .* below the unshield value/);
      expect(planTransfer(bound(4n)).summary.unshield?.value).toBe(5n);
    });
  });

  it('binds unshield.adaptContract into boundParams.adaptContract (relay-adapt / yield adapter)', () => {
    const ADAPTER = `0x${'ad'.repeat(20)}` as const;
    const BINDING = `0x${'ef'.repeat(32)}` as const; // e.g. encodeYieldDepositBinding(...)
    const plan = planTransfer({
      ...base,
      outputs: [],
      txos: [txo(0, 5n)],
      unshield: { recipient: ADAPTER, value: 5n, adaptContract: ADAPTER, adaptParams: BINDING },
    });
    // For a yield lend/redeem the unshield goes TO the adapter, and adaptContract commits it.
    expect(plan.boundParams.adaptContract).toBe(ADAPTER);
    expect(plan.boundParams.adaptParams).toBe(BINDING);
    expect(plan.boundParams.unshield).toBe(1);
  });

  it('plans a spend in a non-USDC token (multi-token wallets)', () => {
    // The wallet scans all pool tokens; the spend path must honour a non-USDC tokenAddress
    // (e.g. yield vault shares on redeem), selecting only that token's notes.
    const plan = planTransfer({
      ...base,
      tokenAddress: DAI,
      outputs: [{ toShieldedAddress: RECIPIENT, value: 3n }],
      txos: [txo(0, 6n, DAI_HASH), txo(0, 100n, USDC_HASH, 1)], // the USDC note must be ignored
    });
    expect(plan.summary.tokenAddress).toBe(DAI);
    expect(plan.shape.nullifiers).toBe(1);
    expect(plan.summary.inputTotal).toBe(6n);
  });

  it('omits the unshield change commitment on an exact-cover unshield', () => {
    const RECIPIENT_EVM = `0x${'ab'.repeat(20)}` as const;
    const plan = planTransfer({
      ...base,
      outputs: [],
      txos: [txo(0, 5n)],
      unshield: { recipient: RECIPIENT_EVM, value: 5n },
    });
    expect(plan.summary.changeValue).toBe(0n);
    expect(plan.shape.commitments).toBe(1); // unshield only, no change, no fee
    expect(plan.boundParams.unshield).toBe(1);
  });

  it('omits the change commitment on an exact spend', () => {
    const plan = planTransfer({
      ...base,
      txos: [txo(0, 4n)],
      fee: { broadcasterShieldedAddress: BROADCASTER, value: 1n },
    });
    expect(plan.summary.changeValue).toBe(0n);
    expect(plan.shape.commitments).toBe(2); // recipient + fee, no change
  });

  it('omits the fee output when no fee is requested', () => {
    const plan = planTransfer({ ...base, txos: [txo(0, 5n)] });
    expect(plan.summary.feeOutput).toBeUndefined();
    expect(plan.summary.changeValue).toBe(2n);
    expect(plan.shape.commitments).toBe(2); // recipient + change
  });

  it('accumulates multiple inputs when no single note covers the spend', () => {
    const plan = planTransfer({
      ...base,
      outputs: [{ toShieldedAddress: RECIPIENT, value: 5n }],
      txos: [txo(0, 2n, USDC_HASH, 0), txo(0, 2n, USDC_HASH, 1), txo(0, 2n, USDC_HASH, 2)],
    });
    expect(plan.shape.nullifiers).toBe(3);
    expect(plan.summary.inputTotal).toBe(6n);
    expect(plan.summary.changeValue).toBe(1n);
  });

  it('enforces the single-tree constraint (balance split across trees cannot combine)', () => {
    expect(() =>
      planTransfer({
        ...base,
        outputs: [{ toShieldedAddress: RECIPIENT, value: 5n }],
        txos: [txo(0, 3n), txo(1, 3n)], // neither tree alone covers 5
      }),
    ).toThrow(InsufficientBalanceError);
  });

  it('prefers the tree that needs the fewest inputs', () => {
    const plan = planTransfer({
      ...base,
      outputs: [{ toShieldedAddress: RECIPIENT, value: 5n }],
      txos: [txo(0, 10n), txo(1, 3n, USDC_HASH, 0), txo(1, 3n, USDC_HASH, 1)],
    });
    // Tree 0 covers with 1 input; tree 1 would need 2 → pick tree 0.
    expect(plan.boundParams.treeNumber).toBe(0);
    expect(plan.shape.nullifiers).toBe(1);
    expect(plan.merkleRoot).toBe(111n);
  });

  it('ignores notes of other tokens', () => {
    expect(() =>
      planTransfer({ ...base, txos: [txo(0, 100n, DAI_HASH)] }),
    ).toThrow(InsufficientBalanceError);
  });

  it('throws InsufficientBalanceError when balance cannot cover amount + fee', () => {
    expect(() =>
      planTransfer({
        ...base,
        txos: [txo(0, 3n)],
        fee: { broadcasterShieldedAddress: BROADCASTER, value: 1n }, // needs 4, have 3
      }),
    ).toThrow(InsufficientBalanceError);
  });

  it('rejects an unprovable shape up front when supportedShapes is configured (P1.5)', () => {
    // WHY: a fragmented wallet needing e.g. 3 inputs produces a shape (3x2) the deployment may have no
    // artifact for. Fail at plan time with a typed error, not after the signer ran + 30s of proving.
    const supportedShapes = new Set(['1x2', '2x2']); // no 3x2
    // 3 dust notes to cover 5 → 3 inputs (3x2 with change). Not in the set → reject.
    expect(() =>
      planTransfer({
        ...base,
        outputs: [{ toShieldedAddress: RECIPIENT, value: 5n }],
        txos: [txo(0, 2n, USDC_HASH, 0), txo(0, 2n, USDC_HASH, 1), txo(0, 2n, USDC_HASH, 2)],
        supportedShapes,
      }),
    ).toThrow(UnsupportedCircuitShapeError);

    // A single note covering the spend is a supported 1x2 (recipient + change) → allowed.
    const plan = planTransfer({
      ...base,
      outputs: [{ toShieldedAddress: RECIPIENT, value: 5n }],
      txos: [txo(0, 8n)],
      supportedShapes,
    });
    expect(plan.shape).toEqual({ nullifiers: 1, commitments: 2 });
  });

  it('returns the selected input TXOs (for the witness builder)', () => {
    const big = txo(0, 6n, USDC_HASH, 0);
    const plan = planTransfer({
      ...base,
      txos: [big, txo(0, 4n, USDC_HASH, 1)],
      fee: { broadcasterShieldedAddress: BROADCASTER, value: 1n },
    });
    // 3 + 1 fee covered by the single 6-note.
    expect(plan.selectedInputs).toEqual([big]);
    expect(plan.selectedInputs[0]!.position).toBe(0);
  });
});

describe('planWitnessInputs — the plan owns its merkle proofs (SPEC §4.6, plan/prove race)', () => {
  const mkPlan = (merkleProofs: bigint[][]): Plan => ({
    shape: { nullifiers: merkleProofs.length, commitments: 1 },
    merkleRoot: 111n,
    summary: { tokenAddress: USDC, inputTotal: 6n, outputs: [], changeValue: 0n },
    boundParams: {
      treeNumber: 0, minGasPrice: 0n, unshield: 0, chainID: 31337n,
      adaptContract: '0x0000000000000000000000000000000000000000',
      adaptParams: `0x${'00'.repeat(32)}`,
      ownerField: `0x${'00'.repeat(32)}`,
      publicOutputs: [],
    },
    selectedInputs: merkleProofs.map((_, i) => txo(0, 6n, USDC_HASH, i)),
    merkleProofs,
  });

  it('builds witness inputs from the plan-captured proofs, not from any live tree state', () => {
    // WHY: prove() must consume the proofs snapshotted at plan time; a fresh derivation against a
    // tree that a sync grew in the meantime yields path elements inconsistent with plan.merkleRoot,
    // and the circuit's root constraint fails ~30s into proving, after the spend signature was released.
    const proofs = [[1n, 2n, 3n], [4n, 5n, 6n]];
    const inputs = planWitnessInputs(mkPlan(proofs));
    expect(inputs.map((i) => i.merkleProofElements)).toEqual(proofs);
    expect(inputs.map((i) => i.position)).toEqual([0, 1]);
  });

  it('throws if a captured proof is missing (a plan not built by the wallet)', () => {
    const plan = { ...mkPlan([[1n]]), merkleProofs: [] as bigint[][] };
    expect(() => planWitnessInputs(plan)).toThrow(/missing a captured merkle proof/);
  });
});
