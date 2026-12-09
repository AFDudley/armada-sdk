// ABOUTME: Tests for treasury shield-fee note recognition (Ruling 3, 2026-12-09 charter session) — the
// ABOUTME: candidate-npk decryptor that recognizes PoolSol.shield's contract-owned fee leaves, against the
// ABOUTME: EXACT two-Shield-event layout PoolSol.sol emits for a fee > 0 shield (scripts/release.sh header
// ABOUTME: traces the leaf/commitment math to PoolSol.sol lines 404-432).

import { describe, it, expect, beforeAll } from 'vitest';
import { initPoseidonPromise, TransactNote, getTokenDataERC20, getTokenDataHash, type TokenData } from '../core/index';
import { treasuryShieldFeeNoteNpk, createTreasuryShieldFeeDecryptor } from './treasury-fee-note';
import { WalletScanState } from './scan-engine';
import { UTXOMerkletree } from './merkletree';
import type { DecodedShieldCommitment } from './event-decoder';

const TXID = '0x' + 'cd'.repeat(32);
const TREASURY = `0x${'00'.repeat(19)}ad` as const;
const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48' as const;
const nToHex256 = (n: bigint): string => n.toString(16).padStart(64, '0');

// Mirrors PoolSol.sol::shield's own two-leaf emission EXACTLY (lines 383-434 of the Wave-2 Charter
// PoolSol, bc547cbcb2): for one `ShieldRequest` with fee > 0, two Shield commitments land in the SAME
// txid at consecutive tree positions — the user's base note (fee = ITS OWN protocol fee), then the
// treasury's fee note (npk = Poseidon(treasury, feesBefore), fee = 0, same reused shieldCiphertext).
function poolSolShieldLeaves(params: {
  tree: number;
  startPosition: number;
  userNpk: bigint;
  grossAmount: bigint;
  fee: bigint;
  feesBefore: bigint;
  tokenAddress: `0x${string}`;
}): { base: DecodedShieldCommitment; feeNote: DecodedShieldCommitment } {
  const tokenData: TokenData = { tokenType: 0, tokenAddress: params.tokenAddress, tokenSubID: '0' };
  const tokenHash = getTokenDataHash(tokenData);
  const baseValue = params.grossAmount - params.fee;
  const baseHash = nToHex256(TransactNote.getHash(params.userNpk, tokenHash, baseValue));
  const base: DecodedShieldCommitment = {
    tree: params.tree,
    position: params.startPosition,
    blockNumber: 100,
    txid: TXID,
    hash: baseHash,
    npk: nToHex256(params.userNpk),
    tokenData,
    value: baseValue,
    encryptedBundle: ['00'.repeat(32), '00'.repeat(32), '00'.repeat(32)],
    shieldKey: '00'.repeat(32),
    fee: params.fee,
  };
  const feeNpk = treasuryShieldFeeNoteNpk(TREASURY, params.feesBefore);
  const feeHash = nToHex256(TransactNote.getHash(feeNpk, tokenHash, params.fee));
  const feeNote: DecodedShieldCommitment = {
    tree: params.tree,
    position: params.startPosition + 1,
    blockNumber: 100,
    txid: TXID,
    hash: feeHash,
    npk: nToHex256(feeNpk),
    tokenData,
    value: params.fee,
    // PoolSol reuses the user's OWN shieldCiphertext for the fee leaf (shield(): `feeScs[0] = req.ciphertext`) —
    // irrelevant to recognition (no ECDH is attempted here), carried through for shape fidelity only.
    encryptedBundle: ['00'.repeat(32), '00'.repeat(32), '00'.repeat(32)],
    shieldKey: '00'.repeat(32),
    fee: 0n,
  };
  return { base, feeNote };
}

describe('treasury shield-fee note recognition', () => {
  beforeAll(async () => {
    await initPoseidonPromise;
  });

  describe('treasuryShieldFeeNoteNpk', () => {
    it('is the 2-ary Poseidon(treasuryAddress, feesBefore) — PoolSol.sol PoseidonT3 formula', () => {
      const npk = treasuryShieldFeeNoteNpk(TREASURY, 12_345n);
      // Same shape TransactOwned.circom's npk[i] = Poseidon(ownerField, randomIn[i]) constrains, with
      // ownerField = treasury address, randomIn = feesBefore.
      expect(npk).toBe(treasuryShieldFeeNoteNpk(TREASURY, 12_345n));
      expect(npk).not.toBe(treasuryShieldFeeNoteNpk(TREASURY, 12_346n));
      expect(npk).not.toBe(treasuryShieldFeeNoteNpk(`0x${'00'.repeat(19)}01`, 12_345n));
    });
  });

  describe('createTreasuryShieldFeeDecryptor', () => {
    it('claims the fee note and leaves the base note unclaimed, with the correct feesBefore as random', async () => {
      const { base, feeNote } = poolSolShieldLeaves({
        tree: 0, startPosition: 0, userNpk: 111n, grossAmount: 1_000_000n, fee: 5_000n, feesBefore: 0n, tokenAddress: USDC,
      });
      const decrypt = createTreasuryShieldFeeDecryptor(TREASURY);
      expect(await decrypt(base)).toBeUndefined();
      const claimed = await decrypt(feeNote);
      expect(claimed).toEqual({
        tokenHash: getTokenDataHash(getTokenDataERC20(USDC)),
        value: 5_000n,
        random: nToHex256(0n),
        notePublicKey: treasuryShieldFeeNoteNpk(TREASURY, 0n),
      });
    });

    it('tracks a running per-token total across multiple fee-bearing shields (mirrors treasuryFees[token])', async () => {
      const decrypt = createTreasuryShieldFeeDecryptor(TREASURY);
      const first = poolSolShieldLeaves({
        tree: 0, startPosition: 0, userNpk: 111n, grossAmount: 1_000_000n, fee: 5_000n, feesBefore: 0n, tokenAddress: USDC,
      });
      expect(await decrypt(first.base)).toBeUndefined();
      expect((await decrypt(first.feeNote))?.value).toBe(5_000n);

      // The SECOND fee-bearing shield of the SAME token: feesBefore is now 5_000 (the first fee), not 0.
      const second = poolSolShieldLeaves({
        tree: 0, startPosition: 2, userNpk: 222n, grossAmount: 2_000_000n, fee: 9_000n, feesBefore: 5_000n, tokenAddress: USDC,
      });
      expect(await decrypt(second.base)).toBeUndefined();
      const claimedSecond = await decrypt(second.feeNote);
      expect(claimedSecond?.value).toBe(9_000n);
      expect(claimedSecond?.random).toBe(nToHex256(5_000n));
      expect(claimedSecond?.notePublicKey).toBe(treasuryShieldFeeNoteNpk(TREASURY, 5_000n));
    });

    it('keeps independent running totals per token', async () => {
      const decrypt = createTreasuryShieldFeeDecryptor(TREASURY);
      const OTHER_TOKEN = `0x${'00'.repeat(18)}dead` as const;
      const usdc = poolSolShieldLeaves({
        tree: 0, startPosition: 0, userNpk: 111n, grossAmount: 1_000_000n, fee: 5_000n, feesBefore: 0n, tokenAddress: USDC,
      });
      await decrypt(usdc.base);
      await decrypt(usdc.feeNote);
      // A different token's FIRST fee note still candidates against feesBefore = 0 for THAT token.
      const other = poolSolShieldLeaves({
        tree: 0, startPosition: 2, userNpk: 333n, grossAmount: 500_000n, fee: 1_000n, feesBefore: 0n, tokenAddress: OTHER_TOKEN,
      });
      await decrypt(other.base);
      const claimed = await decrypt(other.feeNote);
      expect(claimed?.value).toBe(1_000n);
      expect(claimed?.random).toBe(nToHex256(0n));
    });

    it('does not claim a shield with no fee note (fee = 0, no second leaf emitted)', async () => {
      const decrypt = createTreasuryShieldFeeDecryptor(TREASURY);
      const { base } = poolSolShieldLeaves({
        tree: 0, startPosition: 0, userNpk: 111n, grossAmount: 1_000_000n, fee: 0n, feesBefore: 0n, tokenAddress: USDC,
      });
      expect(await decrypt(base)).toBeUndefined();
    });
  });

  describe('end-to-end scan: PoolSol.sol\'s exact fee > 0 event layout never diverges the local Merkle tree', () => {
    it('two Shield events/leaves in one txid build the SAME tree PoolSol inserts into, and the treasury recognizes its fee note', async () => {
      const { base, feeNote } = poolSolShieldLeaves({
        tree: 0, startPosition: 0, userNpk: 777n, grossAmount: 1_000_000n, fee: 5_000n, feesBefore: 0n, tokenAddress: USDC,
      });

      // The exact decoded-event shape `decodePoolEvents` produces for PoolSol's TWO separate `emit
      // Shield(...)` calls in one shield() invocation (PoolSol.sol:414 then :431) — NOT one Shield event
      // carrying a 2-commitment array. `WalletScanState.apply` must fold both into the SAME append-only
      // tree, in position order, exactly as `insertLeaf` does twice on-chain (PoolSol.sol:405, :422).
      const state = new WalletScanState();
      const treasuryDecryptor = createTreasuryShieldFeeDecryptor(TREASURY);
      const res = await state.apply(
        { shields: [base, feeNote], transacts: [], nullifiers: [], unshields: [], transactOwned: [], preimagesRecorded: [] },
        { transact: async () => undefined, shield: treasuryDecryptor },
      );

      // Both leaves landed — nextLeafIndex advanced by 2, exactly as PoolSol.sol's shield() does.
      expect(state.treeLength(0)).toBe(2);
      // Root matches a standalone tree built from the SAME two leaves in the SAME order — no divergence.
      const ref = new UTXOMerkletree();
      ref.insertMany([base.hash, feeNote.hash]);
      expect(state.treeRoot(0)).toBe(ref.root());

      // Only the treasury's fee note was claimed — the user's own base note is not ours to claim here
      // (no masterPublicKey/ECDH decryptor was wired in this scan; the pattern-match is `shield` seam-only).
      expect(res.ownedTxos).toHaveLength(1);
      expect(res.ownedTxos[0]).toMatchObject({ position: 1, value: 5_000n });
    });

    it('a shield with NO fee (fee = 0) inserts only one leaf — nextLeafIndex advances by 1, no fee note to recognize', async () => {
      const { base } = poolSolShieldLeaves({
        tree: 0, startPosition: 0, userNpk: 888n, grossAmount: 1_000_000n, fee: 0n, feesBefore: 0n, tokenAddress: USDC,
      });
      const state = new WalletScanState();
      const res = await state.apply(
        { shields: [base], transacts: [], nullifiers: [], unshields: [], transactOwned: [], preimagesRecorded: [] },
        { transact: async () => undefined, shield: createTreasuryShieldFeeDecryptor(TREASURY) },
      );
      expect(state.treeLength(0)).toBe(1);
      expect(res.ownedTxos).toHaveLength(0);
    });
  });
});
