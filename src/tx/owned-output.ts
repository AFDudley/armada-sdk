// ABOUTME: Contract-owned output notes for a plain `transact()` spend (P2a external-owner outputs) —
// ABOUTME: `ownedNpk` + the `ContractOwnedOutputRequest` witness-output variant `buildWitness` understands,
// ABOUTME: closing the gap `AdjudicatorSol.depositFromNote` needs (no wallet key ever derives this npk).

import { poseidon } from '../core/index';

/**
 * A contract-owned output note's public key: `Poseidon(uint256(owner), random)` — the SAME shape
 * `TransactOwned.circom`'s `npk[i] = Poseidon(ownerField, randomIn[i])` constrains for an INPUT note
 * (and `treasuryShieldFeeNoteNpk`/`AdjudicatorSol.ownedNpk` compute for a contract-minted OUTPUT): a
 * note no wallet's `masterPublicKey` ever derives, spendable later only via `transactOwned()` with
 * `ownerField = owner` (or recognized by the contract itself, e.g. `AdjudicatorSol.depositFromNote`'s
 * `expectedNpk = ownedNpk(depositRandom)` with `owner = address(this)`).
 *
 * `random` is an unconstrained field element here (TransactOwned.circom §1a note) — a full 32-byte
 * value is as valid a witness as the 16-byte convention a wallet-derived note's random uses.
 */
export function ownedNpk(owner: `0x${string}`, random: bigint): bigint {
  return poseidon([BigInt(owner), random]);
}

/**
 * A plain-`transact()` output note targeting a contract-owned `npk` (NOT a wallet's masterPublicKey) —
 * e.g. the deposit note `AdjudicatorSol.depositFromNote` expects at `boundParams.publicOutputs[0]`.
 * Unlike a wallet output, it is never encrypted to a receiver (there is no viewing key to encrypt to):
 * `prepareWitness`/`buildWitness`/`buildOwnedWitness` disclose it in cleartext instead, appending its
 * `CommitmentPreimage` to `BoundParams.publicOutputs` automatically — a caller never has to keep that
 * disclosure in sync with the output by hand.
 */
export interface ContractOwnedOutputRequest {
  readonly kind: 'contractOwned';
  /** The contract address authorized to later spend this note via `transactOwned()` (`ownerField`),
   * or that itself recognizes `ownedNpk(this, random)` on an entry point (e.g. `depositFromNote`). */
  readonly owner: `0x${string}`;
  /** The note's randomness — see `ownedNpk`'s doc comment for why a bare 32-byte field element is valid here. */
  readonly random: bigint;
  readonly value: bigint;
}
