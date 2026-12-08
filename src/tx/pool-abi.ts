// ABOUTME: The canonical `IArmadaPool` ABI (armada-nitro's `IArmadaPool.sol`, generated from
// ABOUTME: armada-poc's `IShieldModule`/`ITransactModule`) — one source of truth for every pool entry
// ABOUTME: point's selector. `transact`/`transactOwned` reuse `TRANSACTION_STRUCT` (decode.ts); this file
// ABOUTME: adds the `preimageOf` view-call codec (N1a: the public preimage registry `transactOwned`/
// ABOUTME: `ragequit`-style flows read after a contract-owned spend, per docs/wallet-shielded-ragequit.md).

import { Interface } from 'ethers';
import { TRANSACTION_STRUCT } from './decode';
import type { CommitmentPreimage } from './serialize';

// Reused by `shield()`'s `ShieldRequest[]` param and `preimageOf()`'s return value (IArmadaPool.sol).
const COMMITMENT_PREIMAGE_STRUCT = '(bytes32 npk,(uint8 tokenType,address tokenAddress,uint256 tokenSubID) token,uint120 value)';
const SHIELD_CIPHERTEXT_STRUCT = '(bytes32[3] encryptedBundle,bytes32 shieldKey)';

/**
 * The complete `IArmadaPool` interface this SDK targets, in Charter order: `shield`, `transact`,
 * `transactOwned`, `preimageOf`, `merkleRoot`, `treeNumber`. Selector-exact against
 * `armada-nitro/src/armada/IArmadaPool.sol` (verified via `cast sig`/`cast sig-event` against the
 * compiled `armada-poc` `IShieldModule`/`ITransactModule` artifacts — see `pool-abi.test.ts`).
 */
export const POOL_ABI = [
  `function shield((${COMMITMENT_PREIMAGE_STRUCT} preimage,${SHIELD_CIPHERTEXT_STRUCT} ciphertext)[] shieldRequests, address integrator)`,
  `function transact(${TRANSACTION_STRUCT}[] _transactions)`,
  `function transactOwned(${TRANSACTION_STRUCT}[] _transactions)`,
  `function preimageOf(bytes32 commitment) view returns (${COMMITMENT_PREIMAGE_STRUCT})`,
  `function merkleRoot() view returns (bytes32)`,
  `function treeNumber() view returns (uint256)`,
] as const;

const iface = new Interface(POOL_ABI as unknown as string[]);

const b32 = (n: bigint): string => `0x${n.toString(16).padStart(64, '0')}`;

/** `preimageOf(bytes32)` calldata — the N1a public preimage registry read (IArmadaPool.sol). */
export function encodePreimageOfCalldata(commitment: bigint | `0x${string}`): `0x${string}` {
  const hex = typeof commitment === 'bigint' ? b32(commitment) : commitment;
  return iface.encodeFunctionData('preimageOf', [hex]) as `0x${string}`;
}

/** Decode `preimageOf`'s return value into the `CommitmentPreimage` it recorded (every field zero when unset). */
export function decodePreimageOfResult(data: string): CommitmentPreimage {
  const [raw] = iface.decodeFunctionResult('preimageOf', data) as unknown as [
    { npk: string; token: { tokenType: bigint; tokenAddress: string; tokenSubID: bigint }; value: bigint },
  ];
  return {
    npk: BigInt(raw.npk),
    tokenType: Number(raw.token.tokenType),
    tokenAddress: raw.token.tokenAddress as `0x${string}`,
    tokenSubID: BigInt(raw.token.tokenSubID),
    value: BigInt(raw.value),
  };
}
