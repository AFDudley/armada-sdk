// ABOUTME: Treasury shield-fee note recognition (Ruling 3, 2026-12-09 charter session; "shield fees must be
// ABOUTME: shielded") — PoolSol.shield mints a SECOND, contract-owned leaf to the treasury for every nonzero
// ABOUTME: shield fee. Its plaintext npk is deterministic (no ECDH, no ciphertext to decrypt), so recognizing
// ABOUTME: it is a candidate-npk match, tracked per token exactly as PoolSol's own `treasuryFees[token]` is.

import { poseidon, getTokenDataHash } from '../core/index';
import type { DecodedShieldCommitment } from './event-decoder';
import type { Decryptor, OwnedNote } from './scan-engine';

// Browser-safe hex helper (core does not re-export ByteUtils).
function nToHex256(n: bigint): string {
  return n.toString(16).padStart(64, '0');
}

/**
 * The treasury's shield-fee note public key — `PoolSol.sol::shield`'s `feeNpk`:
 * `PoseidonT3.poseidon([bytes32(uint256(uint160(treasury))), bytes32(uint256(feesBefore))])`, where
 * `feesBefore` is `treasuryFees[token]` BEFORE this shield's own fee is added. This is the SAME 2-ary
 * Poseidon `TransactNote.getNullifier` uses for `Poseidon(key, leafIndex)` (reused unmodified), and the
 * SAME shape `TransactOwned.circom`'s `npk[i] = Poseidon(ownerField, randomIn[i])` constrains for an
 * input note — i.e. this note is deliberately a contract-owned TransactOwned note with
 * `ownerField = treasury's address` and `random = feesBefore`: the treasury spends it later via
 * `transactOwned()` (ownerField = treasury), using `feesBefore` as that note's `randomIn` witness value.
 * `randomIn` is an unconstrained field element in the circuit (TransactOwned.circom §1a) — not
 * bit-decomposed like a user note's 128-bit random — so a `feesBefore` wider than 16 bytes is still a
 * valid witness value; `createTreasuryShieldFeeDecryptor` below encodes it as a full 32-byte field
 * element accordingly, not the user-note convention's 16 bytes.
 */
export function treasuryShieldFeeNoteNpk(treasuryAddress: `0x${string}`, feesBefore: bigint): bigint {
  return poseidon([BigInt(treasuryAddress), feesBefore]);
}

/**
 * Build the treasury's `shield` decryptor (`WalletDecryptors.shield`): recognizes its own shield-fee
 * notes among the Shield leaves a scan folds in, WITHOUT any ECDH or ciphertext decryption — a shield
 * commitment's `(npk, token, value)` is already plaintext on-chain (PoolSol's `CommitmentPreimage`), so
 * ownership is just a candidate-npk match.
 *
 * MUST be called on every Shield commitment of `treasuryAddress`'s tracked tokens, strictly in on-chain
 * position order (the order `WalletScanState.apply` already folds leaves in). It mirrors
 * `treasuryFees[token]` with the SAME one-request LAG `feesBefore` has on-chain: `PoolSol.sol::shield`
 * reads `feesBefore` and uses it for BOTH the fee note's `feeNpk` AND the storage update
 * `treasuryFees[token] = feesBefore + fee` — so a request's own fee is visible to `treasuryFees[token]`
 * starting only with the FOLLOWING shield of that token, never the fee note the SAME request itself
 * mints. Each leaf's `fee` is therefore applied to the running total one leaf late (held in `pendingFee`
 * and folded in right after the candidate for THIS leaf is read) — correct whether the preceding shield
 * minted one leaf (fee = 0, nothing to recognize) or two (fee > 0, its own fee note immediately follows).
 *
 * Returns a fresh, stateful decryptor — one instance per scan (its running totals are NOT persisted;
 * replaying history from genesis after a restore reconstructs the same totals deterministically from the
 * `fee` field every past Shield commitment already carries).
 */
export function createTreasuryShieldFeeDecryptor(treasuryAddress: `0x${string}`): Decryptor<DecodedShieldCommitment> {
  const total = new Map<string, bigint>(); // lowercase token address -> treasuryFees[token], lagged by one leaf
  const pendingFee = new Map<string, bigint>(); // the previous leaf's OWN `fee`, not yet folded into `total`
  return (commitment: DecodedShieldCommitment): Promise<OwnedNote | undefined> => {
    const tokenKey = commitment.tokenData.tokenAddress.toLowerCase();
    const feesBefore = total.get(tokenKey) ?? 0n;
    total.set(tokenKey, feesBefore + (pendingFee.get(tokenKey) ?? 0n));
    pendingFee.set(tokenKey, commitment.fee ?? 0n);

    const npkHex = commitment.npk.startsWith('0x') ? commitment.npk : `0x${commitment.npk}`;
    const npk = BigInt(npkHex);
    if (npk !== treasuryShieldFeeNoteNpk(treasuryAddress, feesBefore)) return Promise.resolve(undefined);
    const tokenHash = getTokenDataHash({ ...commitment.tokenData, tokenAddress: tokenKey });
    return Promise.resolve({
      tokenHash,
      value: commitment.value,
      random: nToHex256(feesBefore),
      notePublicKey: npk,
    });
  };
}
