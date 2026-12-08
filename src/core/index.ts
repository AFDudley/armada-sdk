// ABOUTME: core/ — the PINNED, byte-compatible crypto core surface. Re-exports primitives adapted
// ABOUTME: from the vendored Railgun engine (SPEC §2/§3.2); byte-parity enforced by test/vectors.

// Poseidon(BN254) — the foundational hash. `initPoseidonPromise` must resolve before use (WASM init).
export { poseidon, poseidonHex, initPoseidonPromise } from '../../vendor/railgun-engine/dist/utils/poseidon';

// curve25519 scalar-mult WASM init — must resolve before ECDH note decryption (`getSharedSymmetricKey`).
// A separate WASM from Poseidon's, initialized as its own module-load side effect; both must be awaited
// before the first scan (`createArmadaSdk` gates on them) or trial-decryption can run against un-ready WASM.
export { initCurve25519Promise } from '../../vendor/railgun-engine/dist/utils/scalar-multiply';

// Notes: commitment hash `getHash(npk, tokenHash, value)` + `getNullifier(nullifyingKey, leafIndex)`.
export { TransactNote } from '../../vendor/railgun-engine/dist/note/transact-note';

// Unshield output note — npk = recipient EVM address; `.hash` is the (public) unshield commitment,
// `.preImage` the plaintext {npk, token, value} the contract pays out on. No ciphertext (it's public).
export { UnshieldNoteERC20 } from '../../vendor/railgun-engine/dist/note/erc20/unshield-note-erc20';

// Merkle: proof verification + the node combiner (Poseidon left/right).
export { verifyMerkleProof, createDummyMerkleProof } from '../../vendor/railgun-engine/dist/merkletree/merkle-proof';
export { hashLeftRight } from '../../vendor/railgun-engine/dist/merkletree/merkle-math';
export { MERKLE_ZERO_VALUE, MERKLE_ZERO_VALUE_BIGINT, TREE_DEPTH } from '../../vendor/railgun-engine/dist/models/merkletree-types';

// Spend-authorization EdDSA (BabyJubjub) — verify a signature over the poseidon intent digest.
export { verifyEDDSA, signEDDSA, getPublicSpendingKey, getPublicViewingKey } from '../../vendor/railgun-engine/dist/utils/keys-utils';

// Note ECIES: viewing-key blinding + ECDH shared symmetric key for note ciphertext encrypt/decrypt.
export { getNoteBlindingKeys, getSharedSymmetricKey } from '../../vendor/railgun-engine/dist/utils/keys-utils';

// Token data helpers + note/tx enums used by the note ciphertext codec.
export { getTokenDataERC20, getTokenDataHash } from '../../vendor/railgun-engine/dist/note/note-util';
export { OutputType, TokenType } from '../../vendor/railgun-engine/dist/models/formatted-types';
export type { TokenData, Ciphertext } from '../../vendor/railgun-engine/dist/models/formatted-types';
export { ChainType } from '../../vendor/railgun-engine/dist/models/engine-types';
export type { Chain } from '../../vendor/railgun-engine/dist/models/engine-types';
export { TXIDVersion } from '../../vendor/railgun-engine/dist/models/txid-version';
export type { TokenDataGetter } from '../../vendor/railgun-engine/dist/note/transact-note';

// Wallet source tag — must be set before creating a transfer note (annotation-data requirement).
// Import the default then re-export as a value. A bare `export { default as WalletInfo }` of the
// vendored CJS module gets double-wrapped by the bundler's interop when the built dist is consumed
// (the class ends up at `.default.default`), so unwrap defensively to the concrete class.
import WalletInfoDefault from '../../vendor/railgun-engine/dist/wallet/wallet-info';
export const WalletInfo = ((WalletInfoDefault as unknown as { default?: typeof WalletInfoDefault }).default ??
  WalletInfoDefault) as typeof WalletInfoDefault;

// Shield notes: ownership decryption (decryptRandom via shieldKey ECDH) + note-public-key/hash helpers.
export { ShieldNote } from '../../vendor/railgun-engine/dist/note/shield-note';
export { ShieldNoteERC20 } from '../../vendor/railgun-engine/dist/note/erc20/shield-note-erc20';

// Key derivation — mnemonic → wallet nodes → keypairs/masterPublicKey; 0zk address encode/decode.
export { Mnemonic } from '../../vendor/railgun-engine/dist/key-derivation/bip39';
export { deriveNodes, WalletNode } from '../../vendor/railgun-engine/dist/key-derivation/wallet-node';
export type { SpendingKeyPair, ViewingKeyPair, SpendingPublicKey } from '../../vendor/railgun-engine/dist/key-derivation/wallet-node';
export { encodeAddress, decodeAddress } from '../../vendor/railgun-engine/dist/key-derivation/bech32';
export type { AddressData } from '../../vendor/railgun-engine/dist/key-derivation/bech32';

// BabyJubJub point pack/unpack — the spending-public-key compression used by shareable viewing keys.
export { Babyjubjub } from '../../vendor/railgun-engine/dist/key-derivation/babyjubjub';
