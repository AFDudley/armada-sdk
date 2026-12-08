// ABOUTME: Selector/calldata encoding parity tests for the IArmadaPool ABI (§4.6) — every selector is
// ABOUTME: checked against values independently computed via `cast sig`/`cast sig-event` (foundry, an
// ABOUTME: external tool) against the real compiled IShieldModule/ITransactModule/IArmadaPool interfaces,
// ABOUTME: not against this SDK's own output (test-validity.md: no self-parity, no golden-value pinning).

import { describe, it, expect, beforeAll } from 'vitest';
import { Interface } from 'ethers';
import { initPoseidonPromise, getTokenDataERC20, getTokenDataHash } from '../core/index';
import { deriveKeyset, type Keyset } from '../wallet/derive';
import { tryDecryptShield } from '../sync/shield-crypto';
import type { DecodedShieldCommitment } from '../sync/index';
import { buildShieldRequest, generateShieldPrivateKey } from './shield';
import { POOL_ABI, encodePreimageOfCalldata, decodePreimageOfResult } from './pool-abi';
import { TRANSACT_ABI, TRANSACT_OWNED_ABI } from './decode';

const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const strip = (h: string): string => (h.startsWith('0x') ? h.slice(2) : h);

// Selectors computed independently via `cast sig "<canonical signature>"` against the exact function
// signatures declared in `armada-nitro/src/armada/IArmadaPool.sol` (itself generated from armada-poc's
// `IShieldModule.sol`/`ITransactModule.sol`) — not derived by running any code in this repo.
const EXPECTED_SELECTOR: Record<string, string> = {
  shield: '0xcd6a3d7f',
  transact: '0x407ae1b2',
  transactOwned: '0x4b5d810b',
  preimageOf: '0xaea84375',
  merkleRoot: '0x2eb4a7ab',
  treeNumber: '0x66503315',
};

describe('IArmadaPool ABI selector parity (cast sig oracle)', () => {
  const iface = new Interface(POOL_ABI as unknown as string[]);

  for (const [fn, expected] of Object.entries(EXPECTED_SELECTOR)) {
    it(`${fn}() selector matches IArmadaPool.sol`, () => {
      expect(iface.getFunction(fn)!.selector).toBe(expected);
    });
  }

  it('TRANSACT_ABI (decode.ts/serialize.ts) and POOL_ABI agree on the transact() selector', () => {
    const transactIface = new Interface(TRANSACT_ABI as unknown as string[]);
    expect(transactIface.getFunction('transact')!.selector).toBe(EXPECTED_SELECTOR['transact']);
  });

  it('TRANSACT_OWNED_ABI (decode.ts/serialize.ts) and POOL_ABI agree on the transactOwned() selector', () => {
    const ownedIface = new Interface(TRANSACT_OWNED_ABI as unknown as string[]);
    expect(ownedIface.getFunction('transactOwned')!.selector).toBe(EXPECTED_SELECTOR['transactOwned']);
  });
});

describe('preimageOf(bytes32) codec', () => {
  const iface = new Interface(POOL_ABI as unknown as string[]);

  it('encodePreimageOfCalldata encodes the commitment at the real selector', () => {
    const commitment = `0x${'ab'.repeat(32)}` as const;
    const data = encodePreimageOfCalldata(commitment);
    expect(data.slice(0, 10)).toBe(EXPECTED_SELECTOR['preimageOf']);
    const [decodedCommitment] = iface.decodeFunctionData('preimageOf', data);
    expect(decodedCommitment).toBe(commitment);
  });

  it('accepts a bigint commitment, zero-padded to 32 bytes', () => {
    const data = encodePreimageOfCalldata(42n);
    const [decodedCommitment] = iface.decodeFunctionData('preimageOf', data);
    expect(BigInt(decodedCommitment as string)).toBe(42n);
  });

  it('decodePreimageOfResult decodes a real on-chain CommitmentPreimage return value', () => {
    const encodedResult = iface.encodeFunctionResult('preimageOf', [
      [`0x${'cd'.repeat(32)}`, [0, USDC, 0n], 123_456n],
    ]);
    const decoded = decodePreimageOfResult(encodedResult);
    expect(decoded.npk).toBe(BigInt(`0x${'cd'.repeat(32)}`));
    expect(decoded.tokenType).toBe(0);
    expect(decoded.tokenAddress.toLowerCase()).toBe(USDC);
    expect(decoded.tokenSubID).toBe(0n);
    expect(decoded.value).toBe(123_456n);
  });

  it('decodePreimageOfResult decodes the zero (unset) preimage for a commitment never recorded', () => {
    const encodedResult = iface.encodeFunctionResult('preimageOf', [
      [`0x${'00'.repeat(32)}`, [0, '0x0000000000000000000000000000000000000000', 0n], 0n],
    ]);
    const decoded = decodePreimageOfResult(encodedResult);
    expect(decoded.npk).toBe(0n);
    expect(decoded.value).toBe(0n);
  });
});

describe('shield() ShieldRequest wire compatibility', () => {
  const iface = new Interface(POOL_ABI as unknown as string[]);
  let receiver: Keyset;

  beforeAll(async () => {
    await initPoseidonPromise;
    receiver = await deriveKeyset(new Uint8Array(32).fill(0x22));
  });

  it('a request built by buildShieldRequest round-trips through the real shield(ShieldRequest[],address) ABI', async () => {
    const { shieldRequest } = await buildShieldRequest(
      { shieldedAddress: receiver.shieldedAddress, amount: 777n, tokenAddress: USDC },
      generateShieldPrivateKey(),
    );

    const tuple = [
      [
        shieldRequest.preimage.npk,
        [shieldRequest.preimage.token.tokenType, shieldRequest.preimage.token.tokenAddress, shieldRequest.preimage.token.tokenSubID],
        shieldRequest.preimage.value,
      ],
      [shieldRequest.ciphertext.encryptedBundle, shieldRequest.ciphertext.shieldKey],
    ];
    const data = iface.encodeFunctionData('shield', [[tuple], '0x0000000000000000000000000000000000000000']);
    expect(data.slice(0, 10)).toBe(EXPECTED_SELECTOR['shield']);

    const [decodedRequests] = iface.decodeFunctionData('shield', data);
    const decoded = decodedRequests[0] as unknown as {
      preimage: { npk: string; token: { tokenType: bigint; tokenAddress: string; tokenSubID: bigint }; value: bigint };
      ciphertext: { encryptedBundle: readonly string[]; shieldKey: string };
    };
    expect(decoded.preimage.npk).toBe(shieldRequest.preimage.npk);
    expect(decoded.preimage.value).toBe(shieldRequest.preimage.value);
    expect(decoded.preimage.token.tokenAddress.toLowerCase()).toBe(USDC);

    // Round-trip proof it is genuinely the same note: the recipient recovers it via tryDecryptShield
    // reading the SAME fields the real contract's ABI just decoded, not a copy the SDK fabricated.
    const asCommitment: DecodedShieldCommitment = {
      tree: 0, position: 0, blockNumber: 1, txid: `0x${'ab'.repeat(32)}`,
      hash: strip(decoded.preimage.npk),
      npk: strip(decoded.preimage.npk),
      tokenData: getTokenDataERC20(decoded.preimage.token.tokenAddress),
      value: decoded.preimage.value,
      encryptedBundle: [
        strip(decoded.ciphertext.encryptedBundle[0]!),
        strip(decoded.ciphertext.encryptedBundle[1]!),
        strip(decoded.ciphertext.encryptedBundle[2]!),
      ],
      shieldKey: strip(decoded.ciphertext.shieldKey),
    };
    const recovered = await tryDecryptShield(asCommitment, {
      addressData: { masterPublicKey: receiver.masterPublicKey, viewingPublicKey: receiver.viewingPublicKey },
      viewingPrivateKey: receiver.viewingPrivateKey,
    });
    expect(recovered).toBeDefined();
    expect(recovered!.value).toBe(777n);
    expect(recovered!.tokenHash).toBe(getTokenDataHash(getTokenDataERC20(USDC)));
  });
});
