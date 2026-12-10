// ABOUTME: Transaction-building contracts (SPEC §4.6/§4.6.1) — inspectable Plan → ProofHandle pipeline,
// ABOUTME: typed adaptParams, in-band fee binding, and the native decode API for verifiers. FROZEN.

import type { CircuitShape } from '../prover/index';
import type { CommitmentCiphertextV2, ReceiverNoteKeys, TXO } from '../sync/index';
import type { TokenDataGetter, Chain } from '../core/index';
import type { TransactionData, CommitmentPreimage } from './serialize';

/**
 * Mirrors the relayer `GET /fees` response. Planning doesn't take a quote — it takes an explicit
 * `SpendFee`; use `feeForOperation(quote, op)` to read one tier from a quote. `feesCacheId` and
 * `expiresAt` are for submitting to the relayer (server clock), which the consumer owns.
 */
export interface FeeQuote {
  /** Per-operation fees, USDC raw (6dp) as strings, keyed by op (transfer, unshield, shield, ...). */
  readonly schedule: Readonly<Record<string, string>>;
  readonly broadcasterShieldedAddress: string;
  readonly feesCacheId: string;
  readonly expiresAt: number;
}

export interface CctpBinding {
  readonly kind: 'cctp';
  readonly recipient: `0x${string}`;
  readonly destDomain: number;
  readonly maxFee: bigint;
}

export interface DecodedBoundParams {
  readonly treeNumber: number;
  readonly minGasPrice: bigint;
  readonly unshield: number;
  readonly chainID: bigint;
  readonly adaptContract: `0x${string}`;
  readonly adaptParams: `0x${string}`;
  /** P2a: the circuit's public owner input — zero (`0x0…0`) for a non-owned transaction. */
  readonly ownerField: `0x${string}`;
  /** P2a: plaintext preimages for contract-owned outputs — empty for an ordinary transact. */
  readonly publicOutputs: readonly CommitmentPreimage[];
  /**
   * The binding recovered from the WRAPPER calldata's plaintext args (not from `adaptParams` — that
   * is a one-way keccak commitment). Present only when decoding a wrapper entry point that carries
   * the destination tuple; `undefined` for a bare `transact()`.
   */
  readonly decodedAdaptParams?: CctpBinding;
}

export interface PlanOutput {
  readonly toShieldedAddress: string;
  readonly value: bigint;
  readonly tokenAddress: `0x${string}`;
  readonly memo?: string;
}

/** Human/policy-inspectable summary of a plan — surfaced to the SpendSigner. */
export interface PlanSummary {
  readonly tokenAddress: `0x${string}`;
  readonly inputTotal: bigint;
  readonly outputs: readonly PlanOutput[];
  readonly changeValue: bigint;
  readonly feeOutput?: PlanOutput;
  readonly unshield?: { readonly recipient: `0x${string}`; readonly value: bigint };
}

/**
 * The shape/selection decision produced by `planTransfer` — everything except the tree-dependent
 * merkle proofs (the pure planner has no tree). The wallet augments this into a full `Plan`.
 */
export interface PlanSelection {
  readonly shape: CircuitShape;
  readonly merkleRoot: bigint;
  readonly summary: PlanSummary;
  readonly boundParams: DecodedBoundParams;
  /**
   * The input notes the plan selected (all from `boundParams.treeNumber`). The witness builder reads
   * each note's `random`/`value`/`position` from these and pairs it with the captured merkle proof.
   */
  readonly selectedInputs: readonly TXO[];
}

/**
 * The full inspectable plan handed to `prove`. Extends the selection with each selected input's merkle
 * proof, **captured at plan time from the same tree state as `merkleRoot`** (one per `selectedInputs`
 * entry, same order). The prover reads these instead of re-deriving proofs from live scan state, so the
 * path elements and the public-input root always correspond even if a sync appended commitments to the
 * tree between planning and proving — a stale proof against a fresh root would fail deep in the circuit.
 */
export interface Plan extends PlanSelection {
  readonly merkleProofs: readonly (readonly bigint[])[];
}

/** Calldata ready for submission. */
export interface TransactCalldata {
  readonly to: `0x${string}`;
  readonly data: `0x${string}`;
  readonly value: bigint;
}

/**
 * Owns the proof and the exact plan it proves. No populate-time argument re-matching (the stock
 * SDK's silent proof-cache contract): a handle either encodes its own calldata or is explicitly
 * invalid (`invalidate()`, TTL, or plan-state change). A signed/proved tx has NO on-chain expiry —
 * it stays valid until an input note is nullified; `expiresAt` is a signer/app policy hint only.
 */
export interface ProofHandle {
  toTransactCalldata(): TransactCalldata;
  /**
   * The proved `Transaction` struct itself — for embedding in a WRAPPER call (cross-chain unshield,
   * yield lend/redeem) via `transactionToTuple` + `Interface.encodeFunctionData`, instead of the bare
   * `transact()` calldata `toTransactCalldata` produces. Throws once invalidated.
   */
  toTransactionData(): TransactionData;
  invalidate(): void;
  readonly isValid: boolean;
  readonly expiresAt?: number;
}

/**
 * adaptParams binding encoders matching the deployed contracts (fixes #399, Ruling 6). Each is a
 * one-way keccak256 commitment set on `boundParams.adaptParams`; the yield deposit/redeem/deposit-
 * from-note paths each produce distinct commitments. See `./adapt-params` for the implementations +
 * `verify*` counterparts.
 */
export interface AdaptParamsEncoders {
  encodeCctpBinding(recipient: string, destinationDomain: number, maxFee: bigint): `0x${string}`;
  encodeYieldDepositBinding(
    npk: bigint,
    encryptedBundle: readonly [string, string, string],
    shieldKey: string,
  ): `0x${string}`;
  encodeYieldRedeemBinding(
    npk: bigint,
    encryptedBundle: readonly [string, string, string],
    shieldKey: string,
    feeNpk: bigint,
    feeEncryptedBundle: readonly [string, string, string],
    feeShieldKey: string,
    feeAmount: bigint,
  ): `0x${string}`;
  encodeDepositBinding(channelId: string, expectedHeld: bigint): `0x${string}`;
}

// adaptParams binding encoders + verifiers (fixes #399; `encodeDepositBinding`/`verifyDepositBinding`
// for `AdjudicatorSol.depositFromNote`, Ruling 6).
export {
  CCTP_UNSHIELD_DOMAIN_TAG,
  encodeCctpBinding,
  verifyCctpBinding,
  encodeYieldDepositBinding,
  verifyYieldDepositBinding,
  encodeYieldRedeemBinding,
  verifyYieldRedeemBinding,
  encodeDepositBinding,
  verifyDepositBinding,
} from './adapt-params';

export interface DecodedTransact {
  readonly nullifiers: readonly bigint[];
  readonly commitments: readonly bigint[];
  readonly merkleRoot: bigint;
  readonly boundParams: DecodedBoundParams;
  /**
   * The output note ciphertexts carried in `boundParams` (one per new commitment). `extractFeeOutput`
   * decrypts these with the broadcaster viewing key to recover the in-band fee note.
   */
  readonly commitmentCiphertexts: readonly CommitmentCiphertextV2[];
  /** Set only for unshields — the plaintext unshield preimage (recipient npk, token, value). */
  readonly unshieldPreimage?: {
    readonly npk: bigint;
    readonly tokenAddress: `0x${string}`;
    readonly value: bigint;
  };
}

/** The broadcaster's identity for fee-note recovery — full identity (not just the viewing key). */
export type BroadcasterIdentity = ReceiverNoteKeys;

/**
 * Native decode for verifiers — understands bare `transact()` and the wrapper entry points,
 * replacing the relayer's synthetic-calldata normalization (§4.6). A `transact()` call carries a
 * `Transaction[]`, so the decoder returns one `DecodedTransact` per bundled transaction.
 *
 * `extractFeeOutput` recovers the in-band fee note addressed to the broadcaster. It takes the FULL
 * broadcaster identity (not just the viewing key) and is async because it must *bind* the decrypted
 * value to the transaction: decrypting a ciphertext with the viewing key alone yields an untrusted
 * claimed value — a malicious sender could attach a ciphertext claiming a large fee while the actual
 * on-chain commitment encodes zero or is addressed elsewhere. Binding requires recomputing
 * `npk = poseidon(broadcasterMasterPublicKey, random)` and confirming the note's commitment hash
 * appears in `decoded.commitments`, which needs the master public key.
 */
export interface TransactDecoder {
  decodeTransact(calldata: `0x${string}`): DecodedTransact[];
  extractFeeOutput(
    decoded: DecodedTransact,
    broadcaster: BroadcasterIdentity,
    tokenDataGetter: TokenDataGetter,
    chain?: Chain,
    /** Optional guard: require the fee note be in this token and ≥ this value, else skip it. */
    expected?: { readonly tokenAddress?: `0x${string}`; readonly minValue?: bigint },
  ): Promise<{ tokenAddress: `0x${string}`; value: bigint } | undefined>;
}

// Native transact()/wrapper calldata decoder + in-band fee-note recovery (the TransactDecoder methods).
export { decodeTransact, extractFeeOutput, TRANSACT_ABI, TRANSACT_OWNED_ABI, TRANSACTION_STRUCT } from './decode';

// Wrapper calldata — embed a proved Transaction into the yield / cross-chain-unshield entry points, and encode/decode
// the gasless shield calls (#410).
export {
  buildAtomicCrossChainUnshieldCalldata,
  buildLendAndShieldCalldata,
  buildRedeemAndShieldCalldata,
  buildGaslessShieldCalldata,
  decodeGaslessShieldCalldata,
  buildGaslessCrossChainShieldCalldata,
  decodeGaslessCrossChainShieldCalldata,
} from './wrappers';
export type { ShieldCiphertextArg, GaslessShieldParams, GaslessCrossChainShieldParams } from './wrappers';

// Shield fee gross-up + npk-reconstruction fee verification (§4.6.1/#410).
export { shieldFee, shieldNet, grossUpShieldFee, reconstructShieldNpk, verifyShieldFeeNote } from './shield-fee';
export type { ShieldFeeTiers } from './shield-fee';

// Gasless cross-chain shield — the two ShieldData notes + EIP-712 CrossChainShieldIntent (#410).
export {
  buildGaslessCrossChainShield,
  hashShieldData,
  hashCrossChainShieldIntent,
  buildCrossChainShieldIntentTypedData,
  shieldDataFromRequest,
} from './gasless-cross-chain-shield';
export type { ShieldData, CrossChainShieldIntent, CrossChainShieldIntentTypedData, GaslessCrossChainShieldInput } from './gasless-cross-chain-shield';

// transact() calldata serializer (inverse of decodeTransact) — proof G2 swap + Transaction structs.
export { buildTransactCalldata, buildTransactOwnedCalldata, transactionToTuple } from './serialize';
export type { TransactionData, TransactionBoundParams, CommitmentPreimage } from './serialize';

// The canonical IArmadaPool ABI (shield/transact/transactOwned/preimageOf/merkleRoot/treeNumber) + the
// preimageOf view-call codec (N1a public preimage registry; ragequit-style contract-owned recognition).
export { POOL_ABI, encodePreimageOfCalldata, decodePreimageOfResult } from './pool-abi';

// Preflight — failed findings (from `wallet.preflight`) as typed errors, and the cross-chain-unshield test.
export { assertPreflight, isCrossChainUnshield } from './preflight';

// The broadcaster fee a spend pays — explicit per-proof amount; strict tier lookup from a relayer quote.
export { feeForOperation } from './spend-fee';
export type { SpendFee, FeeOperation } from './spend-fee';
export type { PreflightCheck, PreflightFinding, PreflightResult } from './preflight';

// Shield-request builder — the ShieldRequest struct for privacyPool.shield() (#410).
export { buildShieldRequest, generateShieldPrivateKey } from './shield';
export type { ShieldRequest, ShieldRequestInput } from './shield';

// Gasless shield — EIP-712 ShieldIntent + requestsHash for GaslessShieldWrapper.gaslessShield (#410).
export { buildGaslessShield, hashShieldRequests, buildShieldIntentTypedData, hashShieldIntent, buildPermitTypedData, hashPermit } from './gasless-shield';
export type { GaslessShieldInput, ShieldIntent, ShieldIntentTypedData, PermitMessage, PermitTypedData } from './gasless-shield';

// Spend-intent digest — what a SpendSigner recomputes to check the `message` it is asked to sign (SPEC §4.2.1).
export { computeSpendIntentDigest } from './witness';
export type { SpendIntentContext } from './witness';
