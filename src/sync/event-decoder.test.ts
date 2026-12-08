// ABOUTME: Tests for the pool event decoder (§4.4) — ethers ABI validation, a real shield-leaf-hash
// ABOUTME: cross-check vs commitment-vectors.json, and the offline decode→decrypt→balance pipeline.

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { Interface } from 'ethers';
import { initPoseidonPromise, getTokenDataERC20, type TokenData } from '../core/index';
import { deriveKeyset, type Keyset } from '../wallet/derive';
import {
  POOL_V2_EVENT_ABI,
  formatShieldEvent,
  formatTransactEvent,
  formatNullifiedEvent,
  formatUnshieldEvent,
  formatTransactOwnedEvent,
  formatPreimageRecordedEvent,
  decodePoolEvents,
  type RawShieldArgs,
  type RawTransactArgs,
  type RawNullifiedArgs,
  type RawUnshieldArgs,
  type RawTransactOwnedArgs,
  type RawPreimageRecordedArgs,
  type ParsedPoolLog,
} from './event-decoder';
import { createTransferNote, encryptNoteToReceiver } from './note-crypto';
import { computeBalances, txoFromNote } from './balances';

const TOKEN_ADDRESS = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
const META = { blockNumber: 640, txid: '0x' + 'ab'.repeat(32) };
const b32 = (fill: string): string => '0x' + fill.repeat(32);

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (const byte of bytes) hex += byte.toString(16).padStart(2, '0');
  return hex;
}

describe('pool event decoder (§4.4)', () => {
  beforeAll(async () => {
    await initPoseidonPromise;
  });

  it('decodes real ethers-encoded logs via POOL_V2_EVENT_ABI', () => {
    const iface = new Interface(POOL_V2_EVENT_ABI);

    // Nullified — the simplest: tree + two nullifiers.
    const nulLog = iface.encodeEventLog('Nullified', [7, [b32('11'), b32('22')]]);
    const nulParsed = iface.parseLog(nulLog)!;
    const nullifiers = formatNullifiedEvent(nulParsed.args as unknown as RawNullifiedArgs, META);
    expect(nullifiers).toEqual([
      { tree: 7, nullifier: BigInt(b32('11')), blockNumber: 640, txid: META.txid },
      { tree: 7, nullifier: BigInt(b32('22')), blockNumber: 640, txid: META.txid },
    ]);

    // Transact — one commitment with a full ciphertext struct; positions offset from startPosition.
    const ct = {
      ciphertext: [b32('a1'), b32('a2'), b32('a3'), b32('a4')],
      blindedSenderViewingKey: b32('b1'),
      blindedReceiverViewingKey: b32('b2'),
      annotationData: '0xdead',
      memo: '0xbeef',
    };
    const txLog = iface.encodeEventLog('Transact', [3, 100, [b32('cc')], [ct]]);
    const txParsed = iface.parseLog(txLog)!;
    const transacts = formatTransactEvent(txParsed.args as unknown as RawTransactArgs, META);
    expect(transacts).toHaveLength(1);
    expect(transacts[0]!.tree).toBe(3);
    expect(transacts[0]!.position).toBe(100);
    expect(transacts[0]!.hash).toBe('cc'.repeat(32));
    expect(transacts[0]!.ciphertext.ciphertext).toEqual(['a1'.repeat(32), 'a2'.repeat(32), 'a3'.repeat(32), 'a4'.repeat(32)]);
    expect(transacts[0]!.ciphertext.blindedSenderViewingKey).toHaveLength(32);
    expect(transacts[0]!.ciphertext.memo).toBe('0xbeef');
  });

  it('computes shield leaf hashes matching commitment-vectors.json (differential)', () => {
    const fixturePath = fileURLToPath(new URL('../../test/vectors/commitment-vectors.json', import.meta.url));
    const fixture = JSON.parse(readFileSync(fixturePath, 'utf8')) as {
      tokenAddress: string;
      vectors: Array<{ npk: string; tokenHash: string; value: string; commitment: string }>;
    };
    expect(fixture.vectors.length).toBeGreaterThan(0);

    for (const v of fixture.vectors) {
      const args: RawShieldArgs = {
        treeNumber: 0,
        startPosition: 0,
        commitments: [{ npk: v.npk, token: { tokenType: 0, tokenAddress: fixture.tokenAddress, tokenSubID: 0 }, value: BigInt(v.value) }],
        shieldCiphertext: [{ encryptedBundle: [b32('00'), b32('00'), b32('00')], shieldKey: b32('00') }],
        fees: [0],
      };
      const [decoded] = formatShieldEvent(args, META);
      expect(decoded!.hash).toBe(v.commitment.slice(2)); // leaf hash = Poseidon(npk, tokenHash, value)
    }
  });

  it('decode → decrypt → balance pipeline (fully offline)', async () => {
    const sender: Keyset = await deriveKeyset(new Uint8Array(32).fill(0x11));
    const receiver: Keyset = await deriveKeyset(new Uint8Array(32).fill(0x22));
    const tokenData: TokenData = getTokenDataERC20(TOKEN_ADDRESS);
    const value = 750000n;

    const note = createTransferNote({
      receiverAddressData: { masterPublicKey: receiver.masterPublicKey, viewingPublicKey: receiver.viewingPublicKey },
      senderAddressData: { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey },
      value,
      tokenData,
    });
    const commitment = await encryptNoteToReceiver(
      note,
      { masterPublicKey: sender.masterPublicKey, viewingPublicKey: sender.viewingPublicKey, viewingPrivateKey: sender.viewingPrivateKey },
      receiver.viewingPublicKey,
    );

    // Build the on-chain Transact args carrying this note (0x-prefixed, as a real event would decode).
    const args: RawTransactArgs = {
      treeNumber: 0,
      startPosition: 5,
      hash: [`0x${note.hash.toString(16).padStart(64, '0')}`],
      ciphertext: [
        {
          ciphertext: commitment.ciphertext.map((c) => `0x${c}`),
          blindedSenderViewingKey: `0x${bytesToHex(commitment.blindedSenderViewingKey)}`,
          blindedReceiverViewingKey: `0x${bytesToHex(commitment.blindedReceiverViewingKey)}`,
          annotationData: `0x${commitment.annotationData}`,
          memo: `0x${commitment.memo}`,
        },
      ],
    };

    const [decoded] = formatTransactEvent(args, { blockNumber: 100, txid: META.txid });
    expect(decoded!.position).toBe(5);

    const tokenDataGetter = { getTokenDataFromHash: async () => tokenData };
    const { tryDecryptCommitment } = await import('./note-crypto');
    const recovered = await tryDecryptCommitment(
      decoded!.ciphertext,
      { addressData: { masterPublicKey: receiver.masterPublicKey, viewingPublicKey: receiver.viewingPublicKey }, viewingPrivateKey: receiver.viewingPrivateKey },
      tokenDataGetter,
    );
    expect(recovered).toBeDefined();
    expect(recovered!.value).toBe(value);

    const txo = txoFromNote(recovered!, decoded!.tree, decoded!.position, decoded!.blockNumber, decoded!.txid, 'transact');
    const balances = computeBalances([txo], [], receiver.nullifyingKey, { currentBlock: 200, finalityThreshold: 10 });
    expect(balances).toEqual([{ tokenHash: recovered!.tokenHash, spendable: value, spendableNotes: 1, pending: 0n }]);
  });

  it('decodePoolEvents dispatches by name and ignores unknown events', () => {
    const logs: ParsedPoolLog[] = [
      { name: 'Nullified', args: { treeNumber: 1, nullifier: [b32('01')] } as RawNullifiedArgs, blockNumber: 10, txid: META.txid },
      { name: 'SomethingElse', args: {} as RawNullifiedArgs, blockNumber: 11, txid: META.txid },
    ];
    const out = decodePoolEvents(logs);
    expect(out.nullifiers).toHaveLength(1);
    expect(out.nullifiers[0]!.tree).toBe(1);
    expect(out.shields).toHaveLength(0);
    expect(out.transacts).toHaveLength(0);
  });

  // Independently-computed oracle (NOT derived from this SDK): topic0 = keccak256(canonical event
  // signature), cross-checked via `cast sig-event` (foundry, external tool) against the REAL compiled
  // `IShieldModule`/`ITransactModule` artifacts (armada-poc). A drift here means POOL_V2_EVENT_ABI no
  // longer matches the deployed contract's log topics — every scan would silently stop seeing the event.
  it('matches the real IShieldModule/ITransactModule event topic0 hashes (cast sig-event oracle)', () => {
    const iface = new Interface(POOL_V2_EVENT_ABI);
    const EXPECTED_TOPIC0: Record<string, string> = {
      Shield: '0x3a5b9dc26075a3801a6ddccf95fec485bb7500a91b44cec1add984c21ee6db3b',
      Transact: '0x56a618cda1e34057b7f849a5792f6c8587a2dbe11c83d0254e72cb3daffda7d1',
      Nullified: '0x781745c57906dc2f175fec80a9c691744c91c48a34a83672c41c2604774eb11f',
      Unshield: '0xd93cf895c7d5b2cd7dc7a098b678b3089f37d91f48d9b83a0800a91cbdf05284',
      TransactOwned: '0xf019f72ed84b880c6263ca00ffc032c2a2ff3c8af7b12065f270cace1289011c',
      PreimageRecorded: '0x88f8278de139dad8c57a9a75971ecaa4288d0f3c9218e5933e637d0efc2781d6',
    };
    for (const [name, expected] of Object.entries(EXPECTED_TOPIC0)) {
      expect(iface.getEvent(name)!.topicHash).toBe(expected);
    }
  });

  it('decodes a Shield event with a single commitment', () => {
    const iface = new Interface(POOL_V2_EVENT_ABI);
    const preimage = [b32('aa'), [0, TOKEN_ADDRESS, 0n], 1_000n];
    const ciphertext = [[b32('c1'), b32('c2'), b32('c3')], b32('dd')];
    const log = iface.encodeEventLog('Shield', [2, 10, [preimage], [ciphertext], [5n]]);
    const parsed = iface.parseLog(log)!;
    const [decoded] = formatShieldEvent(parsed.args as unknown as RawShieldArgs, META);
    expect(decoded!.tree).toBe(2);
    expect(decoded!.position).toBe(10);
    expect(decoded!.value).toBe(1_000n);
    expect(decoded!.fee).toBe(5n);
    expect(decoded!.encryptedBundle).toEqual(['c1'.repeat(32), 'c2'.repeat(32), 'c3'.repeat(32)]);
  });

  it('decodes a Shield event with multiple commitments, positions offset from startPosition', () => {
    const iface = new Interface(POOL_V2_EVENT_ABI);
    const mkPreimage = (fill: string, value: bigint) => [b32(fill), [0, TOKEN_ADDRESS, 0n], value];
    const mkCt = (fill: string) => [[b32(fill), b32(fill), b32(fill)], b32(fill)];
    const log = iface.encodeEventLog(
      'Shield',
      [1, 20, [mkPreimage('11', 100n), mkPreimage('22', 200n), mkPreimage('33', 300n)],
        [mkCt('a1'), mkCt('a2'), mkCt('a3')], [1n, 2n, 3n]],
    );
    const parsed = iface.parseLog(log)!;
    const decoded = formatShieldEvent(parsed.args as unknown as RawShieldArgs, META);
    expect(decoded).toHaveLength(3);
    expect(decoded.map((d) => d.position)).toEqual([20, 21, 22]);
    expect(decoded.map((d) => d.value)).toEqual([100n, 200n, 300n]);
    expect(decoded.map((d) => d.fee)).toEqual([1n, 2n, 3n]);
  });

  it('decodes an Unshield event', () => {
    const iface = new Interface(POOL_V2_EVENT_ABI);
    const log = iface.encodeEventLog('Unshield', ['0x1111111111111111111111111111111111111111', [0, TOKEN_ADDRESS, 0n], 900n, 100n]);
    const parsed = iface.parseLog(log)!;
    const decoded = formatUnshieldEvent(parsed.args as unknown as RawUnshieldArgs, META);
    expect(decoded.to).toBe('0x1111111111111111111111111111111111111111');
    expect(decoded.amount).toBe(900n);
    expect(decoded.fee).toBe(100n);
    expect(decoded.tokenData.tokenAddress).toBe(TOKEN_ADDRESS);
  });

  it('decodes a TransactOwned event (contract-owned spend, P2a) with no ciphertext', () => {
    const iface = new Interface(POOL_V2_EVENT_ABI);
    const log = iface.encodeEventLog('TransactOwned', [4, 50, [b32('f0'), b32('f1')]]);
    const parsed = iface.parseLog(log)!;
    const decoded = formatTransactOwnedEvent(parsed.args as unknown as RawTransactOwnedArgs, META);
    expect(decoded).toHaveLength(2);
    expect(decoded[0]).toEqual({ tree: 4, position: 50, blockNumber: META.blockNumber, txid: META.txid, hash: 'f0'.repeat(32) });
    expect(decoded[1]!.position).toBe(51);
    expect(decoded[1]!.hash).toBe('f1'.repeat(32));
  });

  it('decodes a PreimageRecorded event', () => {
    const iface = new Interface(POOL_V2_EVENT_ABI);
    const log = iface.encodeEventLog('PreimageRecorded', [b32('77')]);
    const parsed = iface.parseLog(log)!;
    const decoded = formatPreimageRecordedEvent(parsed.args as unknown as RawPreimageRecordedArgs, META);
    expect(decoded).toEqual({ commitment: '77'.repeat(32), blockNumber: META.blockNumber, txid: META.txid });
  });

  it('decodePoolEvents dispatches TransactOwned and PreimageRecorded', () => {
    const logs: ParsedPoolLog[] = [
      { name: 'TransactOwned', args: { treeNumber: 1, startPosition: 0, hash: [b32('aa')] } as RawTransactOwnedArgs, blockNumber: 10, txid: META.txid },
      { name: 'PreimageRecorded', args: { commitment: b32('bb') } as RawPreimageRecordedArgs, blockNumber: 11, txid: META.txid },
    ];
    const out = decodePoolEvents(logs);
    expect(out.transactOwned).toEqual([{ tree: 1, position: 0, blockNumber: 10, txid: META.txid, hash: 'aa'.repeat(32) }]);
    expect(out.preimagesRecorded).toEqual([{ commitment: 'bb'.repeat(32), blockNumber: 11, txid: META.txid }]);
  });
});
