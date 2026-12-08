// ABOUTME: Tests for runPreflight (§4.7) — root freshness, nullifier-unspent, fee-quote expiry over a
// ABOUTME: Plan, with injected on-chain queries so the orchestration is exercised without a chain.

import { describe, it, expect } from 'vitest';
import { AbiCoder } from 'ethers';
import { runPreflight, readShieldsPaused, assertPreflight, isCrossChainUnshield, type PreflightQueries, type PreflightResult } from './preflight';
import { FeeQuoteExpiredError, InsufficientBalanceError, InvalidRequestError, NoteAlreadySpentError, RootMismatchError } from '../errors';
import type { Plan } from './index';

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as const;

// A minimal plan spending two inputs from tree 0, proved against root 111.
const plan = (): Plan => ({
  shape: { nullifiers: 2, commitments: 1 },
  merkleRoot: 111n,
  summary: { tokenAddress: USDC, inputTotal: 6n, outputs: [], changeValue: 0n },
  boundParams: {
    treeNumber: 0, minGasPrice: 0n, unshield: 0, chainID: 31337n,
    adaptContract: '0x0000000000000000000000000000000000000000', adaptParams: `0x${'00'.repeat(32)}`,
    ownerField: `0x${'00'.repeat(32)}`, publicOutputs: [],
  },
  selectedInputs: [
    { tree: 0, position: 0, tokenHash: 'ee', value: 3n, blockNumber: 1, txid: '0x', origin: 'transact', random: '00'.repeat(16), notePublicKey: 0n },
    { tree: 0, position: 1, tokenHash: 'ee', value: 3n, blockNumber: 1, txid: '0x', origin: 'transact', random: '00'.repeat(16), notePublicKey: 0n },
  ],
  merkleProofs: [[1n], [2n]],
});

const nullifiers = [{ tree: 0, nullifier: 10n }, { tree: 0, nullifier: 20n }];
const allGood: PreflightQueries = { isKnownRoot: async () => true, isNullifierSpent: async () => false };
const NOW = 1_000_000;

describe('runPreflight (§4.7)', () => {
  it('passes when the root is fresh, no input is spent, the fee quote is unexpired, and balances suffice', async () => {
    const res = await runPreflight({ plan: plan(), nullifiers, queries: allGood, quoteDeadline: NOW + 1, now: NOW });
    expect(res.ok).toBe(true);
    expect(res.findings.map((f) => f.check)).toEqual([
      'root-freshness', 'nullifier-unspent', 'nullifier-unspent', 'fee-quote-expiry', 'balance-sufficiency',
    ]);
    expect(res.findings.every((f) => f.ok)).toBe(true);
  });

  it('checks every group of a split spend: each distinct root once, and each group\'s balance', async () => {
    const a = plan();
    const b: Plan = { ...plan(), merkleRoot: 222n };
    const seenRoots: bigint[] = [];
    const queries: PreflightQueries = {
      isKnownRoot: async (_tree, root) => { seenRoots.push(root); return root === 111n; },
      isNullifierSpent: async () => false,
    };
    const res = await runPreflight({ plan: [a, a, b], nullifiers, queries, now: NOW });
    expect(seenRoots.sort()).toEqual([111n, 222n]);
    expect(res.ok).toBe(false);
    expect(res.findings.filter((f) => f.check === 'root-freshness').map((f) => f.ok)).toEqual([true, false]);
    expect(res.findings.filter((f) => f.check === 'balance-sufficiency')).toHaveLength(3);
  });

  it('fails balance-sufficiency when the plan inputs do not cover outputs + fee + unshield', async () => {
    const p = plan();
    const underfunded: typeof p = { ...p, summary: { ...p.summary, inputTotal: 1n, outputs: [{ toShieldedAddress: '0zk', value: 5n, tokenAddress: USDC }] } };
    const res = await runPreflight({ plan: underfunded, nullifiers, queries: allGood, now: NOW });
    expect(res.ok).toBe(false);
    expect(res.findings.find((f) => f.check === 'balance-sufficiency')).toMatchObject({ ok: false });
  });

  it('runs cctp-liveness only when provided, failing on a dead messenger', async () => {
    const live = await runPreflight({ plan: plan(), nullifiers, queries: allGood, now: NOW, cctpLiveness: async () => true });
    expect(live.findings.find((f) => f.check === 'cctp-liveness')).toMatchObject({ ok: true });

    const dead = await runPreflight({ plan: plan(), nullifiers, queries: allGood, now: NOW, cctpLiveness: async () => false });
    expect(dead.ok).toBe(false);
    expect(dead.findings.find((f) => f.check === 'cctp-liveness')).toMatchObject({ ok: false });

    // Not provided (transfer/unshield) → no cctp-liveness finding.
    const none = await runPreflight({ plan: plan(), nullifiers, queries: allGood, now: NOW });
    expect(none.findings.some((f) => f.check === 'cctp-liveness')).toBe(false);
  });

  it('runs shield-pause only when provided, failing when shields are paused', async () => {
    const paused = await runPreflight({ plan: plan(), nullifiers, queries: allGood, now: NOW, shieldsPaused: async () => true });
    expect(paused.ok).toBe(false);
    expect(paused.findings.find((f) => f.check === 'shield-pause')).toMatchObject({ ok: false });

    const open = await runPreflight({ plan: plan(), nullifiers, queries: allGood, now: NOW, shieldsPaused: async () => false });
    expect(open.findings.find((f) => f.check === 'shield-pause')).toMatchObject({ ok: true });
  });

  it('fails root-freshness when the plan root is no longer in the pool history', async () => {
    const res = await runPreflight({ plan: plan(), nullifiers, queries: { ...allGood, isKnownRoot: async () => false }, now: NOW });
    expect(res.ok).toBe(false);
    expect(res.findings.find((f) => f.check === 'root-freshness')).toMatchObject({ ok: false });
  });

  it('fails nullifier-unspent when an input note is already spent on-chain', async () => {
    // Only the second nullifier (20n) is spent → its finding fails, overall fails.
    const queries: PreflightQueries = { isKnownRoot: async () => true, isNullifierSpent: async (_t, n) => n === 20n };
    const res = await runPreflight({ plan: plan(), nullifiers, queries, now: NOW });
    expect(res.ok).toBe(false);
    const nf = res.findings.filter((f) => f.check === 'nullifier-unspent');
    expect(nf.map((f) => f.ok)).toEqual([true, false]);
  });

  it('flags a passed quote deadline, and omits the check entirely when no deadline is given', async () => {
    const expired = await runPreflight({ plan: plan(), nullifiers, queries: allGood, quoteDeadline: NOW, now: NOW });
    expect(expired.ok).toBe(false);
    expect(expired.findings.find((f) => f.check === 'fee-quote-expiry')).toMatchObject({ ok: false });

    const noQuote = await runPreflight({ plan: plan(), nullifiers, queries: allGood, now: NOW });
    expect(noQuote.findings.some((f) => f.check === 'fee-quote-expiry')).toBe(false);
    expect(noQuote.ok).toBe(true);
  });
});

describe('readShieldsPaused (§4.7 shield-pause reader)', () => {
  const coder = AbiCoder.defaultAbiCoder();
  const CONTROLLER = '0x' + '55'.repeat(20);

  it('encodes shieldsPaused() and decodes the boolean from an injected eth_call', async () => {
    const ethCall = async (tx: { to: string; data: string }): Promise<string> => {
      expect(tx.to).toBe(CONTROLLER);
      expect(tx.data.slice(0, 10)).toBe('0x4d52a10e'); // selector of shieldsPaused()
      return coder.encode(['bool'], [true]);
    };
    expect(await readShieldsPaused(ethCall, CONTROLLER)).toBe(true);
    expect(await readShieldsPaused(async () => coder.encode(['bool'], [false]), CONTROLLER)).toBe(false);
  });
});

describe('assertPreflight — failed findings become typed errors (#121)', () => {
  const failing = (check: PreflightResult['findings'][number]['check']): PreflightResult => ({
    ok: false,
    findings: [{ check: 'root-freshness', ok: true }, { check, ok: false, detail: `${check} failed` }],
  });

  it('passes silently when every finding is ok', () => {
    expect(() => assertPreflight({ ok: true, findings: [{ check: 'root-freshness', ok: true }] })).not.toThrow();
  });

  it('maps each failed check to the matching error', () => {
    // WHY: SPEC §6.5 needs the claim race (an input already spent) to surface as NoteAlreadySpentError,
    // and consumers match errors on `code` — the mapping belongs in the SDK, not re-derived per app.
    expect(() => assertPreflight(failing('root-freshness'))).toThrow(RootMismatchError);
    expect(() => assertPreflight(failing('nullifier-unspent'))).toThrow(NoteAlreadySpentError);
    expect(() => assertPreflight(failing('fee-quote-expiry'))).toThrow(FeeQuoteExpiredError);
    expect(() => assertPreflight(failing('balance-sufficiency'))).toThrow(InsufficientBalanceError);
    expect(() => assertPreflight(failing('cctp-liveness'))).toThrow(InvalidRequestError);
    expect(() => assertPreflight(failing('shield-pause'))).toThrow(InvalidRequestError);
    expect(() => assertPreflight(failing('nullifier-unspent'))).toThrow('nullifier-unspent failed');
  });
});

describe('isCrossChainUnshield — one classification from what the proof commits (#121)', () => {
  const ZERO_PARAMS = `0x${'00'.repeat(32)}` as const;
  const ZERO_ADDR = `0x${'00'.repeat(20)}` as const;
  const YIELD = `0x${'ab'.repeat(20)}` as const;
  const WRAPPER = `0x${'cd'.repeat(20)}` as const;
  const bp = (adaptContract: `0x${string}`, adaptParams: `0x${string}`) => ({ adaptContract, adaptParams });

  it('a plain transfer or unshield (no adapt binding) is not cross-chain', () => {
    expect(isCrossChainUnshield(bp(ZERO_ADDR, ZERO_PARAMS), YIELD)).toBe(false);
  });

  it('a binding to the yield adapter is a yield op, not cross-chain', () => {
    expect(isCrossChainUnshield(bp(YIELD, `0x${'11'.repeat(32)}`), YIELD.toUpperCase().replace('0X', '0x'))).toBe(false);
  });

  it('any other adapt binding is cross-chain — whether or not the caller passed the decoded binding', () => {
    // WHY: preflight used to key on `decodedAdaptParams` (only present when the caller passed
    // `adaptBinding`), so a CCTP unshield planned with just `adaptParams` skipped the liveness check.
    expect(isCrossChainUnshield(bp(WRAPPER, `0x${'11'.repeat(32)}`), YIELD)).toBe(true);
    expect(isCrossChainUnshield(bp(WRAPPER, `0x${'11'.repeat(32)}`), undefined)).toBe(true);
  });
});
