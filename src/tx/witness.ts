// ABOUTME: buildWitness (SPEC §4.6) — assembles the Railgun transfer circuit inputs from full input
// ABOUTME: notes + merkle proofs + output notes + the SpendSigner EdDSA signature. Matches stock transaction.ts.

import { AbiCoder, keccak256 } from 'ethers';
import {
  poseidon,
  TransactNote,
  UnshieldNoteERC20,
  getTokenDataERC20,
  getTokenDataHash,
  decodeAddress,
  OutputType,
  verifyEDDSA,
  type TokenData,
  type AddressData,
} from '../core/index';
import { createTransferNote, encryptNoteToReceiver, type CommitmentCiphertextV2 } from '../sync/index';
import { AbortedError, InvalidRequestError, SignerContractViolationError } from '../errors';
import type { SpendSigner, SpendSignRequest, EddsaSignature } from '../wallet/index';
import type { PlanSummary, DecodedBoundParams, CctpBinding } from './index';
import type { CircuitShape } from '../prover/index';
import type { TransactionBoundParams, CommitmentPreimage } from './serialize';
import { ownedNpk, type ContractOwnedOutputRequest } from './owned-output';
export { ownedNpk, type ContractOwnedOutputRequest } from './owned-output';

/**
 * The fully-bound spend intent handed to the `SpendSigner` (SPEC §4.2.1). It carries EVERYTHING needed
 * to (a) inspect the intent — including the decoded cross-chain binding on `boundParams.decodedAdaptParams`
 * — and (b) recompute the signed `message` from first principles via `computeSpendIntentDigest`, so an
 * external/policy signer never has to trust a digest it cannot verify against the human-readable context.
 */
export interface SpendIntentContext {
  readonly nullifiers: readonly bigint[];
  readonly commitmentsOut: readonly bigint[];
  readonly merkleRoot: bigint;
  readonly boundParams: DecodedBoundParams;
  /** The output-note ciphertexts folded into `boundParamsHash` — required to recompute the digest. */
  readonly commitmentCiphertext: readonly CommitmentCiphertextV2[];
  readonly summary: PlanSummary;
}

// `BoundParamsCore` — the SNARK-public-input-bound SUBSET of the Charter 9-field `BoundParams`
// (`ownerField`/`publicOutputs` are the P2a contract-owned-spend additions, NOT hashed — see
// `PoolContract.lean`'s `boundParamsHash`, which builds `BoundParamsCore` from exactly these seven
// fields before `keccak`ing it). `minGasPrice` is `uint72` here — Armada widened it from stock
// Railgun's `uint48` (`IArmadaPool.sol`), so this can't reuse the vendored `hashBoundParamsV2` (that
// one is byte-correct for the ORIGINAL Railgun pool, not this fork).
const BOUND_PARAMS_CORE_ABI_TYPE =
  'tuple(uint16 treeNumber, uint72 minGasPrice, uint8 unshield, uint64 chainID, address adaptContract, bytes32 adaptParams, ' +
  'tuple(bytes32[4] ciphertext, bytes32 blindedSenderViewingKey, bytes32 blindedReceiverViewingKey, bytes annotationData, bytes memo)[] commitmentCiphertext)';

// BN254/SNARK scalar field — matches `PoolContract.lean`'s `SNARK_SCALAR_FIELD` and the vendored
// `SNARK_PRIME` (`vendor/railgun-engine/src/utils/constants.ts`).
const SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

const abiCoder = AbiCoder.defaultAbiCoder();

export interface BoundParamsCoreHashInput {
  readonly treeNumber: number;
  readonly minGasPrice: bigint;
  readonly unshield: number;
  readonly chainID: bigint;
  readonly adaptContract: string;
  readonly adaptParams: string;
  readonly commitmentCiphertext: readonly {
    readonly ciphertext: readonly string[];
    readonly blindedSenderViewingKey: string;
    readonly blindedReceiverViewingKey: string;
    readonly annotationData: string;
    readonly memo: string;
  }[];
}

// `keccak256(abi.encode(BoundParamsCore)) % SNARK_SCALAR_FIELD` — byte-for-byte what `PoolContract.lean`'s
// `boundParamsHash` computes on-chain over the pool's own `BoundParamsCore` struct.
export function hashBoundParamsCore(core: BoundParamsCoreHashInput): bigint {
  const encoded = abiCoder.encode([BOUND_PARAMS_CORE_ABI_TYPE], [core]);
  return BigInt(keccak256(encoded)) % SNARK_SCALAR_FIELD;
}

/**
 * Hash the bound params exactly as the circuit/contract does (`hashBoundParamsCore`). Only the six
 * proof-bound fields + the output ciphertexts enter the hash — `decodedAdaptParams`, `ownerField` and
 * `publicOutputs` are inspection-only / not proof-bound (the proof commits the one-way `adaptParams`
 * keccak, not the decoded tuple; `ownerField`/`publicOutputs` are the P2a contract-owned-spend
 * additions outside `BoundParamsCore`). Shared by witness assembly and `computeSpendIntentDigest` so
 * both derive byte-identical hashes.
 */
export function hashSpendBoundParams(
  boundParams: Pick<DecodedBoundParams, 'treeNumber' | 'minGasPrice' | 'unshield' | 'chainID' | 'adaptContract' | 'adaptParams'>,
  ciphertexts: readonly CommitmentCiphertextV2[],
): bigint {
  return hashBoundParamsCore({
    treeNumber: boundParams.treeNumber,
    minGasPrice: boundParams.minGasPrice,
    unshield: boundParams.unshield,
    chainID: boundParams.chainID,
    adaptContract: boundParams.adaptContract,
    adaptParams: boundParams.adaptParams,
    commitmentCiphertext: ciphertexts.map((ct) => ({
      ciphertext: ct.ciphertext.map(hx),
      blindedSenderViewingKey: bytesToHex(ct.blindedSenderViewingKey),
      blindedReceiverViewingKey: bytesToHex(ct.blindedReceiverViewingKey),
      annotationData: hx(ct.annotationData),
      memo: hx(ct.memo),
    })),
  });
}

/**
 * Recompute the spend-auth digest (`message`) from an intent context — `poseidon([merkleRoot,
 * boundParamsHash, ...nullifiers, ...commitmentsOut])`. A `SpendSigner` implementation calls this and
 * asserts it equals the `message` it was asked to sign, so a compromised host cannot pair a benign
 * context with a malicious digest (SPEC §4.2.1). `CctpBinding` type re-exported for signer authors.
 */
export function computeSpendIntentDigest(context: SpendIntentContext): bigint {
  const boundParamsHash = hashSpendBoundParams(context.boundParams, context.commitmentCiphertext);
  return poseidon([context.merkleRoot, boundParamsHash, ...context.nullifiers, ...context.commitmentsOut]);
}

export type { CctpBinding };

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000' as const;
const ZERO_BYTES32 = `0x${'00'.repeat(32)}` as const;

const hx = (s: string): string => (s.startsWith('0x') ? s : `0x${s}`);
const bytesToHex = (b: Uint8Array): string => `0x${Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')}`;
const hexToBigInt = (s: string): bigint => BigInt(hx(s));

/** A note being spent: its random/value, tree position (leaf index), and merkle path elements. */
export interface WitnessInput {
  readonly random: string;
  readonly value: bigint;
  readonly position: number;
  readonly merkleProofElements: readonly bigint[];
}

/** An output note to create, in emit order (broadcaster fee FIRST per Spike 2, then recipients, then change). */
export interface WalletOutputRequest {
  readonly kind?: 'wallet';
  readonly receiverAddress: string; // 0zk address
  readonly value: bigint;
  readonly memo?: string;
  /**
   * How the AUTHOR classifies this output (default `Transfer`). It is carried in the note's annotation
   * data, encrypted to the author's own viewing key, and is the only way the sender can later tell a
   * recipient transfer from the broadcaster fee and its own change when reconstructing send history.
   */
  readonly outputType?: OutputType;
}

/**
 * One output request: either an ordinary wallet output (encrypted to a receiver's viewing key) or a
 * `ContractOwnedOutputRequest` (disclosed in cleartext via `publicOutputs` instead). `prepareWitness`/
 * `buildWitness`/`buildOwnedWitness` always emit every wallet output first (so `commitmentCiphertext[i]`
 * keeps pairing with `commitmentsOut[i]` for `i < commitmentCiphertext.length` — `extractFeeOutput`'s own
 * contract), then every contract-owned output (auto-disclosed), then the explicit `unshieldOutput` last
 * (also public) — regardless of this array's own ordering of the two kinds.
 */
export type WitnessOutputRequest = WalletOutputRequest | ContractOwnedOutputRequest;

/** The spending wallet's key material for witness assembly (spend key stays in the SpendSigner). */
export interface WitnessSenderContext {
  readonly masterPublicKey: bigint;
  readonly viewingPublicKey: Uint8Array;
  readonly viewingPrivateKey: Uint8Array;
  readonly nullifyingKey: bigint;
  readonly spendingPublicKey: readonly [bigint, bigint];
  readonly senderAddress: string; // sender's own 0zk (senderAddressData on outputs)
}

export interface BuildWitnessParams {
  readonly inputs: readonly WitnessInput[];
  readonly outputs: readonly WitnessOutputRequest[];
  readonly tokenAddress: `0x${string}`;
  readonly sender: WitnessSenderContext;
  readonly signer: SpendSigner;
  /** The plan summary — forwarded to the signer as the fully-bound intent context. */
  readonly summary: PlanSummary;
  readonly merkleRoot: bigint;
  readonly treeNumber: number;
  readonly chainType: number;
  readonly chainId: number;
  readonly minGasPrice?: bigint;
  /** UnshieldFlag for boundParams (0 NONE / 1 UNSHIELD / 2 OVERRIDE). */
  readonly unshield?: number;
  /**
   * When unshielding: the public output. Built as `UnshieldNoteERC20` (npk = recipient) and appended
   * as the LAST commitment (no ciphertext — it's public). `unshield` (the flag) must be set alongside.
   */
  readonly unshieldOutput?: { readonly recipient: `0x${string}`; readonly value: bigint };
  readonly adaptContract?: `0x${string}`;
  readonly adaptParams?: `0x${string}`;
  /** P2a contract-owned-spend fields — zero/empty for an ordinary (non-owned) transact. */
  readonly ownerField?: `0x${string}`;
  readonly publicOutputs?: readonly CommitmentPreimage[];
  /** Decoded cross-chain binding (inspection-only) surfaced to the signer as `boundParams.decodedAdaptParams`. */
  readonly decodedAdaptParams?: CctpBinding;
}

/** The flattened circuit inputs snarkjs consumes (`FormattedCircuitInputsRailgun`). */
export interface FormattedCircuitInputs {
  readonly merkleRoot: bigint;
  readonly boundParamsHash: bigint;
  readonly nullifiers: bigint[];
  readonly commitmentsOut: bigint[];
  readonly token: bigint;
  readonly publicKey: [bigint, bigint];
  readonly signature: [bigint, bigint, bigint];
  readonly randomIn: bigint[];
  readonly valueIn: bigint[];
  readonly pathElements: bigint[];
  readonly leavesIndices: bigint[];
  readonly nullifyingKey: bigint;
  readonly npkOut: bigint[];
  readonly valueOut: bigint[];
}

export interface BuiltWitness {
  readonly formattedInputs: FormattedCircuitInputs;
  readonly publicInputs: {
    readonly merkleRoot: bigint;
    readonly boundParamsHash: bigint;
    readonly nullifiers: bigint[];
    readonly commitmentsOut: bigint[];
  };
  /** The full bound params (with output ciphertexts) — feeds `buildTransactCalldata`. */
  readonly boundParams: TransactionBoundParams;
  readonly shape: CircuitShape;
}

// 1 byte chainType (top) + 7 bytes chainID → the uint64 "full network id" the contract binds.
function fullNetworkID(chainType: number, chainId: number): bigint {
  return (BigInt(chainType) << 56n) | BigInt(chainId);
}

/**
 * Assemble the transfer circuit witness. Creates the output notes (encrypting each to its receiver),
 * computes nullifiers/commitments, the bound-params hash, and requests the EdDSA spend-auth signature
 * over `poseidon([merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut])`. The output order is
 * caller-controlled and MUST be fee-first. Correctness of the circuit-field format is validated by the
 * tx chain differential; this builds the invariants (nullifiers, commitments, signature, hash) exactly.
 */
export async function buildWitness(params: BuildWitnessParams, signal?: AbortSignal): Promise<BuiltWitness> {
  const prepared = await prepareWitness(params);
  const [signature] = await signWithin(params.signer, [prepared.signRequest], signal);
  if (signature === undefined) {
    throw new SignerContractViolationError('buildWitness: signer returned no signature');
  }
  return prepared.finalize(signature);
}

/**
 * Ask the signer for a batch, passing it `signal`. If the signal fired while the signer was working, the signatures are
 * discarded and this throws `AbortedError`: a cancelled proof never goes on to prove with them.
 */
export async function signWithin(
  signer: SpendSigner,
  requests: readonly SpendSignRequest[],
  signal: AbortSignal | undefined,
): Promise<EddsaSignature[]> {
  if (signal?.aborted) throw new AbortedError('sign: aborted before start');
  const signatures = await signer.signBatch(requests, signal !== undefined ? { signal } : undefined);
  if (signal?.aborted) throw new AbortedError('sign: aborted while the signer was signing');
  return signatures;
}

// Whether `signature` is a valid EdDSA (Poseidon) signature of `message` under `publicKey`. A malformed signature (e.g. a
// point off the curve) makes the verifier throw; that's a bad signature too.
function signatureVerifies(message: bigint, signature: EddsaSignature, publicKey: readonly [bigint, bigint]): boolean {
  try {
    return verifyEDDSA(message, { R8: [signature.R8[0], signature.R8[1]], S: signature.S }, [publicKey[0], publicKey[1]]);
  } catch {
    return false;
  }
}

/** A witness assembled up to the spend-auth signature: the intent to sign, and how to finish once signed. */
export interface PreparedWitness {
  /** The fully-bound intent for the `SpendSigner` (SPEC §4.2.1). */
  readonly signRequest: SpendSignRequest;
  /** Complete the circuit witness with the signer's signature over `signRequest.message`. */
  finalize(signature: EddsaSignature): BuiltWitness;
}

function isContractOwnedOutput(output: WitnessOutputRequest): output is ContractOwnedOutputRequest {
  return output.kind === 'contractOwned';
}

/** `assembleOutputs`'s result: the circuit's output arrays (wallet outputs first, contract-owned
 * next — see `WitnessOutputRequest`'s doc comment), the wallet outputs' ciphertexts, and the
 * contract-owned outputs' auto-disclosed `CommitmentPreimage`s (append to `publicOutputs`). */
interface AssembledOutputs {
  readonly npkOut: bigint[];
  readonly valueOut: bigint[];
  readonly commitmentsOut: bigint[];
  readonly ciphertexts: CommitmentCiphertextV2[];
  readonly disclosedPreimages: CommitmentPreimage[];
}

/**
 * A contract-owned output has no receiver to encrypt a ciphertext to (its `CommitmentPreimage` is
 * disclosed in the clear instead, via `disclosedPreimages`) — but `PoolContract.lean`'s
 * `validateCiphertextCount` (plain `transact()`, `unshield == none`) requires
 * `commitmentCiphertext.length == commitments.length` UNCONDITIONALLY, with no exemption for a
 * disclosed commitment: every output, wallet or contract-owned, needs a slot. The CONTENT is
 * unconstrained by the circuit (`BoundParamsCore.commitmentCiphertext` enters `boundParamsHash`
 * only as opaque bytes nobody needs to decrypt — recognition already happens via the disclosed
 * preimage), so this is an all-zero placeholder, never a real ECIES bundle.
 */
const PLACEHOLDER_CIPHERTEXT: CommitmentCiphertextV2 = {
  ciphertext: [ZERO_BYTES32, ZERO_BYTES32, ZERO_BYTES32, ZERO_BYTES32],
  blindedSenderViewingKey: new Uint8Array(32),
  blindedReceiverViewingKey: new Uint8Array(32),
  memo: '0x',
  annotationData: '0x',
};

/**
 * Process one witness's output-request list, shared by `prepareWitness` and `buildOwnedWitness` so the
 * two circuits can't drift on how a `ContractOwnedOutputRequest` is handled. Every wallet output is
 * created + encrypted to its receiver (the note ECIES send path), in request order; every contract-owned
 * output's `npk = ownedNpk(owner, random)` and commitment `= Poseidon(npk, token, value)` are computed
 * directly (no ciphertext — it has no receiver to encrypt to) and its `CommitmentPreimage` is collected
 * to extend `publicOutputs`. Each contract-owned output ALSO gets a `PLACEHOLDER_CIPHERTEXT` slot (see
 * its own doc comment) so `ciphertexts.length` always equals `commitmentsOut.length`, matching wallet
 * outputs 1:1 even though contract-owned ones carry no real encrypted content. The caller appends any
 * `unshieldOutput` after this result (also public, always last — unchanged from before).
 */
async function assembleOutputs(
  outputs: readonly WitnessOutputRequest[],
  tokenData: TokenData,
  tokenHash: string,
  senderAddressData: AddressData,
  sender: Pick<WitnessSenderContext, 'masterPublicKey' | 'viewingPublicKey' | 'viewingPrivateKey'>,
): Promise<AssembledOutputs> {
  const walletOutputs = outputs.filter((o): o is WalletOutputRequest => !isContractOwnedOutput(o));
  const contractOwnedOutputs = outputs.filter(isContractOwnedOutput);

  const outNotes: TransactNote[] = [];
  const ciphertexts: CommitmentCiphertextV2[] = [];
  for (const out of walletOutputs) {
    const receiverAddressData = decodeAddress(out.receiverAddress);
    const note = createTransferNote({
      receiverAddressData,
      senderAddressData,
      value: out.value,
      tokenData,
      ...(out.memo !== undefined ? { memoText: out.memo } : {}),
      ...(out.outputType !== undefined ? { outputType: out.outputType } : {}),
    });
    const ciphertext = await encryptNoteToReceiver(
      note,
      { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey, viewingPrivateKey: sender.viewingPrivateKey },
      receiverAddressData.viewingPublicKey,
    );
    outNotes.push(note);
    ciphertexts.push(ciphertext);
  }

  const contractOwnedNpks = contractOwnedOutputs.map((o) => ownedNpk(o.owner, o.random));
  const contractOwnedHashes = contractOwnedOutputs.map((o, i) => TransactNote.getHash(contractOwnedNpks[i]!, tokenHash, o.value));
  const disclosedPreimages: CommitmentPreimage[] = contractOwnedOutputs.map((o, i) => ({
    npk: contractOwnedNpks[i]!,
    tokenType: tokenData.tokenType,
    tokenAddress: tokenData.tokenAddress as `0x${string}`,
    tokenSubID: BigInt(tokenData.tokenSubID),
    value: o.value,
  }));

  return {
    npkOut: [...outNotes.map((n) => n.notePublicKey), ...contractOwnedNpks],
    valueOut: [...outNotes.map((n) => n.value), ...contractOwnedOutputs.map((o) => o.value)],
    commitmentsOut: [...outNotes.map((n) => n.hash), ...contractOwnedHashes],
    ciphertexts: [...ciphertexts, ...contractOwnedOutputs.map(() => PLACEHOLDER_CIPHERTEXT)],
    disclosedPreimages,
  };
}

/**
 * Everything `buildWitness` does EXCEPT asking the signer: output notes, nullifiers/commitments, the
 * bound-params hash, and the intent digest. Split out so a multi-group spend can collect every group's
 * intent and hand them to the signer as ONE batch (`proveAll`) before any signature is released.
 */
export async function prepareWitness(params: Omit<BuildWitnessParams, 'signer'>): Promise<PreparedWitness> {
  const tokenData = getTokenDataERC20(params.tokenAddress);
  const tokenHash = getTokenDataHash(tokenData);
  const senderAddressData = decodeAddress(params.sender.senderAddress);

  // Output notes — wallet outputs encrypted to their receiver, contract-owned outputs disclosed via
  // `publicOutputs` instead (see `assembleOutputs`'s doc comment for the emit-order contract).
  const assembled = await assembleOutputs(params.outputs, tokenData, tokenHash, senderAddressData, params.sender);
  const ciphertexts = assembled.ciphertexts;

  // The unshield output (if any) is a PUBLIC commitment appended LAST — npk = recipient EVM address,
  // no ciphertext (it isn't encrypted to anyone). Its hash is `commitmentsOut[last]`, matching the
  // engine's `allOutputs.push(unshieldNote)` + `commitmentsOut = allOutputs.map(n => n.hash)`.
  const unshieldNote = params.unshieldOutput
    ? new UnshieldNoteERC20(params.unshieldOutput.recipient, params.unshieldOutput.value, params.tokenAddress)
    : undefined;

  const npkOut = [...assembled.npkOut, ...(unshieldNote ? [unshieldNote.notePublicKey] : [])];
  const valueOut = [...assembled.valueOut, ...(unshieldNote ? [unshieldNote.value] : [])];
  const commitmentsOut = [...assembled.commitmentsOut, ...(unshieldNote ? [unshieldNote.hash] : [])];
  const nullifiers = params.inputs.map((i) => TransactNote.getNullifier(params.sender.nullifyingKey, i.position));

  const chainID = fullNetworkID(params.chainType, params.chainId);
  const minGasPrice = params.minGasPrice ?? 0n;
  const unshield = params.unshield ?? 0;
  const adaptContract = params.adaptContract ?? ZERO_ADDRESS;
  const adaptParams = params.adaptParams ?? ZERO_BYTES32;
  const ownerField = params.ownerField ?? ZERO_BYTES32;
  const publicOutputs = [...(params.publicOutputs ?? []), ...assembled.disclosedPreimages];

  // The decoded bound params — carries the CCTP binding (inspection-only) alongside the six proof-bound
  // fields. `hashSpendBoundParams` reads only the proof-bound fields + ciphertexts (must match
  // Verifier.hashBoundParams); the signer sees the whole thing plus the ciphertexts to recompute the digest.
  const boundParamsDecoded: DecodedBoundParams = {
    treeNumber: params.treeNumber,
    minGasPrice,
    unshield,
    chainID,
    adaptContract,
    adaptParams,
    ownerField,
    publicOutputs,
    ...(params.decodedAdaptParams !== undefined ? { decodedAdaptParams: params.decodedAdaptParams } : {}),
  };
  const boundParamsHash = hashSpendBoundParams(boundParamsDecoded, ciphertexts);

  // Spend-auth signature over the pinned intent digest — the context is fully bound so the signer can
  // recompute `message` via `computeSpendIntentDigest` (SPEC §4.2.1).
  const message = poseidon([params.merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut]);
  const context: SpendIntentContext = {
    nullifiers,
    commitmentsOut,
    merkleRoot: params.merkleRoot,
    boundParams: boundParamsDecoded,
    commitmentCiphertext: ciphertexts,
    summary: params.summary,
  };

  const finalize = (signature: EddsaSignature): BuiltWitness => {
    // Check the signature before it goes anywhere near the prover: a bad one would only surface as an opaque circuit
    // failure after ~30s of proving (#140).
    if (!signatureVerifies(message, signature, params.sender.spendingPublicKey)) {
      throw new SignerContractViolationError(
        "the SpendSigner returned a signature that doesn't verify against the wallet's spending public key",
      );
    }
    const formattedInputs: FormattedCircuitInputs = {
      merkleRoot: params.merkleRoot,
      boundParamsHash,
      nullifiers,
      commitmentsOut,
      token: hexToBigInt(tokenHash),
      publicKey: [params.sender.spendingPublicKey[0], params.sender.spendingPublicKey[1]],
      signature: [signature.R8[0], signature.R8[1], signature.S],
      randomIn: params.inputs.map((i) => hexToBigInt(i.random)),
      valueIn: params.inputs.map((i) => i.value),
      pathElements: params.inputs.flatMap((i) => [...i.merkleProofElements]),
      leavesIndices: params.inputs.map((i) => BigInt(i.position)),
      nullifyingKey: params.sender.nullifyingKey,
      npkOut,
      valueOut,
    };

    const boundParams: TransactionBoundParams = {
      treeNumber: params.treeNumber,
      minGasPrice,
      unshield,
      chainID,
      adaptContract,
      adaptParams,
      commitmentCiphertext: ciphertexts,
      ownerField,
      publicOutputs,
    };

    return {
      formattedInputs,
      publicInputs: { merkleRoot: params.merkleRoot, boundParamsHash, nullifiers, commitmentsOut },
      boundParams,
      shape: { nullifiers: params.inputs.length, commitments: commitmentsOut.length },
    };
  };

  return { signRequest: { message, context }, finalize };
}

// ════════════════════════════════════════════════════════════
// TransactOwned witness (P2a contract-owned spend) — armada-circuits
// src/operations/TransactOwned.circom (feat/owned-transact-align @ ade636f).
// ════════════════════════════════════════════════════════════

/**
 * The flattened TransactOwned circuit inputs, in EXACTLY the signal order
 * `TransactOwned(N, M)` declares them (armada-circuits' compiled `.sym` map confirms this order for
 * every witness index): public `[merkleRoot, boundParamsHash, nullifiers[N], commitmentsOut[M],
 * ownerField]` first, then the private `token, randomIn[N], valueIn[N], pathElements[N*16],
 * leavesIndices[N], npkOut[M], valueOut[M]`. Unlike the ordinary transfer circuit, there is no
 * `publicKey`/`signature` (no EdDSA) and no `nullifyingKey` — `npk`/`nullifier` derive from `ownerField`
 * alone, and `npk` itself is never a circuit input/output (a private intermediate signal; see that
 * file's public-signal-layout note).
 */
export interface FormattedOwnedCircuitInputs {
  readonly merkleRoot: bigint;
  readonly boundParamsHash: bigint;
  readonly nullifiers: bigint[];
  readonly commitmentsOut: bigint[];
  readonly ownerField: bigint;
  readonly token: bigint;
  readonly randomIn: bigint[];
  readonly valueIn: bigint[];
  readonly pathElements: bigint[];
  readonly leavesIndices: bigint[];
  readonly npkOut: bigint[];
  readonly valueOut: bigint[];
}

export interface BuiltOwnedWitness {
  readonly formattedInputs: FormattedOwnedCircuitInputs;
  /** Public signals in on-chain order — `PrivacyPool.sol::verifyOwned`'s `inputs` array, exactly
   * N+M+3 entries: `[merkleRoot, boundParamsHash, ...nullifiers, ...commitmentsOut, ownerField]`. */
  readonly publicInputs: {
    readonly merkleRoot: bigint;
    readonly boundParamsHash: bigint;
    readonly nullifiers: bigint[];
    readonly commitmentsOut: bigint[];
    readonly ownerField: bigint;
  };
  /** The full bound params (with output ciphertexts) — feeds `buildTransactOwnedCalldata`. */
  readonly boundParams: TransactionBoundParams;
  readonly shape: CircuitShape;
}

export interface BuildOwnedWitnessParams {
  readonly inputs: readonly WitnessInput[];
  readonly outputs: readonly WitnessOutputRequest[];
  readonly tokenAddress: `0x${string}`;
  /**
   * Identity used ONLY to encrypt output-note ciphertexts (the same ECIES send path `buildWitness`
   * uses) — NOT a spend-authorization key. A contract-owned spend's authorization is `ownerField`
   * alone, checked on-chain against `msg.sender` (ITransactModule.sol), so there is no EdDSA signer
   * and no `SpendSigner` round-trip here (contrast `buildWitness`/`prepareWitness`).
   */
  readonly sender: WitnessSenderContext;
  /** The plan summary — carried through for inspection parity with `BuildWitnessParams`. */
  readonly summary: PlanSummary;
  readonly merkleRoot: bigint;
  readonly treeNumber: number;
  readonly chainType: number;
  readonly chainId: number;
  readonly minGasPrice?: bigint;
  /** UnshieldFlag for boundParams (0 NONE / 1 UNSHIELD / 2 OVERRIDE). */
  readonly unshield?: number;
  readonly unshieldOutput?: { readonly recipient: `0x${string}`; readonly value: bigint };
  readonly adaptContract?: `0x${string}`;
  readonly adaptParams?: `0x${string}`;
  /**
   * The contract-owned-spend authorization field (`uint256(uint160(owner))`) — derives every input
   * note's `npk = Poseidon(ownerField, random)` and `nullifier = Poseidon(ownerField, leafIndex)`
   * (TransactOwned.circom §1a/§1d) and is checked on-chain against `msg.sender`. Required and non-zero:
   * an owned witness has no other authorization, unlike a regular transact's EdDSA spend key.
   */
  readonly ownerField: `0x${string}`;
  readonly publicOutputs?: readonly CommitmentPreimage[];
  readonly decodedAdaptParams?: CctpBinding;
}

/**
 * Assemble a TransactOwned witness (SPEC owned-transact): the same output-note creation/encryption
 * `buildWitness` uses, but each INPUT note's `npk`/nullifier derive from `ownerField` directly
 * (TransactOwned.circom) instead of from a wallet's `masterPublicKey`/`nullifyingKey` — and there is no
 * EdDSA signature to request, since the contract's own `msg.sender == ownerField` check on-chain is the
 * authorization. `TransactNote.getHash`/`getNullifier` are the SAME Poseidon formulas the circuit uses
 * (`getNullifier(key, leafIndex) === poseidon([key, leafIndex])`), with `ownerField` standing in for
 * the key — so reusing them keeps this byte-identical to the non-owned path's primitives.
 */
export async function buildOwnedWitness(params: BuildOwnedWitnessParams): Promise<BuiltOwnedWitness> {
  if (params.ownerField === ZERO_BYTES32) {
    throw new InvalidRequestError('buildOwnedWitness: ownerField is required (zero would be unspendable on-chain)');
  }
  const ownerField = hexToBigInt(params.ownerField);
  const tokenData = getTokenDataERC20(params.tokenAddress);
  const tokenHash = getTokenDataHash(tokenData);
  const senderAddressData = decodeAddress(params.sender.senderAddress);

  // Output notes — wallet outputs encrypted to their receiver, contract-owned outputs disclosed via
  // `publicOutputs` instead (see `assembleOutputs`'s doc comment). TransactOwned constrains only
  // `commitmentsOut[j] === Poseidon(npkOut[j], token, valueOut[j])` (§2) — it places no ownership
  // requirement on OUTPUTS, matching ShieldedRagequit.ragequit's design (docs/wallet-shielded-
  // ragequit.md): the contract spends ITS OWN owner-derived input note out to any npk, wallet or
  // contract-owned.
  const assembled = await assembleOutputs(params.outputs, tokenData, tokenHash, senderAddressData, params.sender);
  const ciphertexts = assembled.ciphertexts;

  const unshieldNote = params.unshieldOutput
    ? new UnshieldNoteERC20(params.unshieldOutput.recipient, params.unshieldOutput.value, params.tokenAddress)
    : undefined;

  const npkOut = [...assembled.npkOut, ...(unshieldNote ? [unshieldNote.notePublicKey] : [])];
  const valueOut = [...assembled.valueOut, ...(unshieldNote ? [unshieldNote.value] : [])];
  const commitmentsOut = [...assembled.commitmentsOut, ...(unshieldNote ? [unshieldNote.hash] : [])];

  // Input notes — npk/nullifier derived from ownerField (TransactOwned.circom §1a/§1d), NOT from a
  // wallet nullifyingKey/masterPublicKey. `TransactNote.getNullifier(key, leafIndex)` is already exactly
  // `poseidon([key, leafIndex])` — the circuit's own `nullifier = Poseidon(ownerField, leafIndex)` — so
  // passing `ownerField` as the "key" reuses it unmodified.
  const nullifiers = params.inputs.map((i) => TransactNote.getNullifier(ownerField, i.position));

  const chainID = fullNetworkID(params.chainType, params.chainId);
  const minGasPrice = params.minGasPrice ?? 0n;
  const unshield = params.unshield ?? 0;
  const adaptContract = params.adaptContract ?? ZERO_ADDRESS;
  const adaptParams = params.adaptParams ?? ZERO_BYTES32;
  const publicOutputs = [...(params.publicOutputs ?? []), ...assembled.disclosedPreimages];

  const boundParamsDecoded: DecodedBoundParams = {
    treeNumber: params.treeNumber,
    minGasPrice,
    unshield,
    chainID,
    adaptContract,
    adaptParams,
    ownerField: params.ownerField,
    publicOutputs,
    ...(params.decodedAdaptParams !== undefined ? { decodedAdaptParams: params.decodedAdaptParams } : {}),
  };
  const boundParamsHash = hashSpendBoundParams(boundParamsDecoded, ciphertexts);

  const formattedInputs: FormattedOwnedCircuitInputs = {
    merkleRoot: params.merkleRoot,
    boundParamsHash,
    nullifiers,
    commitmentsOut,
    ownerField,
    token: hexToBigInt(tokenHash),
    randomIn: params.inputs.map((i) => hexToBigInt(i.random)),
    valueIn: params.inputs.map((i) => i.value),
    pathElements: params.inputs.flatMap((i) => [...i.merkleProofElements]),
    leavesIndices: params.inputs.map((i) => BigInt(i.position)),
    npkOut,
    valueOut,
  };

  const boundParams: TransactionBoundParams = {
    treeNumber: params.treeNumber,
    minGasPrice,
    unshield,
    chainID,
    adaptContract,
    adaptParams,
    commitmentCiphertext: ciphertexts,
    ownerField: params.ownerField,
    publicOutputs,
  };

  return {
    formattedInputs,
    publicInputs: { merkleRoot: params.merkleRoot, boundParamsHash, nullifiers, commitmentsOut, ownerField },
    boundParams,
    shape: { nullifiers: params.inputs.length, commitments: commitmentsOut.length, owned: true },
  };
}
