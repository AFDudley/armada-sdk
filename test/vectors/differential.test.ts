// ABOUTME: Differential parity runner — feeds the Phase 0 captured inputs into @armada/sdk/core and
// ABOUTME: asserts byte-identical outputs vs the recorded stock-engine values (SPEC §2 acceptance gate).

import { describe, it, expect, beforeAll } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  poseidon,
  initPoseidonPromise,
  TransactNote,
  verifyMerkleProof,
  verifyEDDSA,
} from '../../src/core/index';
import { hashBoundParamsCore } from '../../src/tx/witness';

const HERE = dirname(fileURLToPath(import.meta.url));
const load = (name: string) => JSON.parse(readFileSync(join(HERE, name), 'utf8'));
const B = (x: string): bigint => BigInt(x);

beforeAll(async () => {
  await initPoseidonPromise;
});

describe('core parity — poseidon(BN254)', () => {
  for (const [i, v] of load('poseidon-vectors.json').vectors.entries()) {
    it(`vector ${i} (${v.inputs.length} inputs)`, () => {
      expect(poseidon(v.inputs.map(B))).toBe(B(v.output));
    });
  }
});

describe('core parity — commitment hash (TransactNote.getHash)', () => {
  for (const [i, v] of load('commitment-vectors.json').vectors.entries()) {
    it(`vector ${i}`, () => {
      expect(TransactNote.getHash(B(v.npk), v.tokenHash, B(v.value))).toBe(B(v.commitment));
    });
  }
});

describe('core parity — nullifier (TransactNote.getNullifier)', () => {
  for (const [i, v] of load('nullifier-vectors.json').vectors.entries()) {
    it(`vector ${i} (leaf ${v.leafIndex})`, () => {
      expect(TransactNote.getNullifier(B(v.nullifyingKey), v.leafIndex)).toBe(B(v.nullifier));
    });
  }
});

describe('core parity — merkle proof (verifyMerkleProof)', () => {
  for (const [i, v] of load('merkle-vectors.json').vectors.entries()) {
    it(`vector ${i} (tree ${v.treeNumber}, leaf ${v.leafIndex})`, () => {
      expect(
        verifyMerkleProof({ leaf: v.leaf, elements: v.pathElements, indices: v.pathIndices, root: v.root }),
      ).toBe(true);
    });
  }
});

describe('core parity — note public key (npk)', () => {
  for (const [i, v] of load('npk-vectors.json').vectors.entries()) {
    it(`vector ${i}`, () => {
      // npk = poseidon([masterPublicKey, hexToBigInt(random)])
      expect(poseidon([B(v.masterPublicKey), BigInt('0x' + v.random)])).toBe(B(v.npk));
    });
  }
});

// `BoundParamsCoreHashInput`'s shape (`src/tx/witness.ts`) — `minGasPrice`/`chainID`/`unshield` are
// `bigint`/`number`, but the captured vectors store them as either decimal (boundparams-hash-vectors.json)
// or 0x-padded hex (transaction-struct-vectors.json) strings; `B`/`Number` parse either representation.
interface VectorBoundParams {
  readonly treeNumber: number;
  readonly minGasPrice: string;
  readonly unshield: number | string;
  readonly chainID: string;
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
const toBoundParamsCore = (bp: VectorBoundParams) => ({
  treeNumber: bp.treeNumber,
  minGasPrice: B(bp.minGasPrice),
  unshield: Number(bp.unshield),
  chainID: B(bp.chainID),
  adaptContract: bp.adaptContract,
  adaptParams: bp.adaptParams,
  commitmentCiphertext: bp.commitmentCiphertext,
});

describe('core parity — boundParams hash (hashBoundParamsCore)', () => {
  for (const [i, v] of load('boundparams-hash-vectors.json').vectors.entries()) {
    it(`vector ${i}`, () => {
      expect(hashBoundParamsCore(toBoundParamsCore(v.boundParams))).toBe(B(v.boundParamsHash));
    });
  }
});

describe('core parity — EdDSA spend authorization (verifyEDDSA)', () => {
  for (const [i, v] of load('eddsa-spend-auth-vectors.json').vectors.entries()) {
    it(`vector ${i}`, () => {
      const signature = {
        R8: [B(v.signature.R8[0]), B(v.signature.R8[1])] as [bigint, bigint],
        S: B(v.signature.S),
      };
      expect(
        verifyEDDSA(B(v.message), signature, [B(v.spendingPublicKey[0]), B(v.spendingPublicKey[1])]),
      ).toBe(true);
    });
  }
});

describe('core parity — TransactionStructV2 (boundParams consistency)', () => {
  for (const [i, v] of load('transaction-struct-vectors.json').vectors.entries()) {
    it(`vector ${i} (shape ${v.shape.nullifiers}x${v.shape.commitments})`, () => {
      expect(hashBoundParamsCore(toBoundParamsCore(v.boundParams))).toBe(B(v.boundParamsHash));
    });
  }
});

// The two Phase 0 vectors that are NOT pure-core primitives are now both covered by the wallet/sync
// layers (no longer deferred):
//   - keyset-vectors.json          → src/wallet/keys.test.ts   (deriveKeyset byte-parity). ✓
//   - note-ciphertext-vectors.json → src/sync/note-crypto.test.ts (ECIES V2 encrypt→decrypt
//                                     round-trip + on-chain envelope structural parity). ✓
