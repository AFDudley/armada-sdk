// ABOUTME: Acceptance gate for ars-04d — proves the 9-field Charter BoundParams/PoolSol/AdjudicatorSol
// ABOUTME: ABI (treeNumber,minGasPrice,unshield,chainID,adaptContract,adaptParams,commitmentCiphertext,
// ABOUTME: ownerField,publicOutputs) round-trips through the BUILT package, and that typecheck + the tx
// ABOUTME: test suite pass. Prints one JSON line: {ok, nine_field_bound_params_ok, typecheck_ok, tx_tests_ok}.

import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = dirname(dirname(fileURLToPath(import.meta.url)));

function run(command, args) {
  try {
    execFileSync(command, args, { cwd: REPO_ROOT, stdio: ['ignore', 'pipe', 'pipe'] });
    return { ok: true };
  } catch (err) {
    return { ok: false, detail: `${err.stdout ?? ''}${err.stderr ?? ''}`.slice(-4000) };
  }
}

// 1. Rebuild dist/ so the check runs against the ACTUAL shipped artifact, never source-only intent.
const build = run('npm', ['run', 'build']);
if (!build.ok) {
  console.log(JSON.stringify({ ok: false, nine_field_bound_params_ok: false, typecheck_ok: false, tx_tests_ok: false, step: 'build', detail: build.detail }));
  process.exit(1);
}

// 2. Static type check.
const typecheck = run('npm', ['run', 'typecheck']);
const typecheck_ok = typecheck.ok;

// 3. The transact()-calldata test suite (serialize/decode/witness/prove/wrappers) — the real-fixture
// e2e path for BoundParams ABI encoding, hashing, and wrapper-entry-point selectors.
const tx = run('npx', ['vitest', 'run', 'src/tx/serialize.test.ts', 'src/tx/decode.test.ts', 'src/tx/witness.test.ts', 'src/tx/prove.test.ts', 'src/tx/wrappers.test.ts']);
const tx_tests_ok = tx.ok;

// 4. Structural + behavioral proof of the 9-field Charter BoundParams, against the BUILT dist/ (real
// IO through the actual public API — no mocked internals): build a transaction whose BoundParams
// carries a non-zero ownerField AND a non-empty publicOutputs, serialize it through
// `buildTransactCalldata`, decode it back through `decodeTransact`, and confirm both fields survive
// byte-for-byte. Also confirms the ABI's `boundParams` tuple literally has 9 components, in the
// Charter order (IArmadaPool.sol / PoolContract.lean / armada-client's transact_abi.rs).
let nine_field_bound_params_ok = false;
let nineFieldDetail;
const distIndex = join(REPO_ROOT, 'dist/index.cjs');
if (!existsSync(distIndex)) {
  nineFieldDetail = 'dist/index.cjs missing after build';
} else {
  try {
    const require = createRequire(import.meta.url);
    const sdk = require(distIndex);
    const { Interface } = require('ethers');

    // Structural: the on-chain boundParams tuple has exactly 9 named components, in Charter order.
    const iface = new Interface(sdk.TRANSACT_ABI);
    const boundParamsComponent = iface.getFunction('transact').inputs[0].arrayChildren.components.find((c) => c.name === 'boundParams');
    const expectedOrder = [
      'treeNumber', 'minGasPrice', 'unshield', 'chainID', 'adaptContract', 'adaptParams',
      'commitmentCiphertext', 'ownerField', 'publicOutputs',
    ];
    const actualOrder = boundParamsComponent.components.map((c) => c.name);
    const structuralOk = actualOrder.length === 9 && expectedOrder.every((name, i) => actualOrder[i] === name);

    // Behavioral: ownerField + publicOutputs round-trip through serialize -> decode byte-for-byte.
    const OWNER_FIELD = `0x${'2a'.repeat(32)}`;
    const USDC = '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48';
    const POOL = `0x${'11'.repeat(20)}`;
    const tx = {
      proof: { a: ['1', '2'], b: [['3', '4'], ['5', '6']], c: ['7', '8'] },
      merkleRoot: 1n,
      nullifiers: [9n],
      commitments: [10n],
      boundParams: {
        treeNumber: 0, minGasPrice: 0n, unshield: 0, chainID: 31337n,
        adaptContract: '0x0000000000000000000000000000000000000000',
        adaptParams: `0x${'00'.repeat(32)}`,
        commitmentCiphertext: [],
        ownerField: OWNER_FIELD,
        publicOutputs: [{ npk: 99n, tokenType: 0, tokenAddress: USDC, tokenSubID: 0n, value: 777n }],
      },
    };
    const { data } = sdk.buildTransactCalldata([tx], POOL);
    const [decoded] = sdk.decodeTransact(data);
    const roundTripOk =
      decoded.boundParams.ownerField === OWNER_FIELD &&
      decoded.boundParams.publicOutputs.length === 1 &&
      decoded.boundParams.publicOutputs[0].npk === 99n &&
      decoded.boundParams.publicOutputs[0].tokenAddress.toLowerCase() === USDC &&
      decoded.boundParams.publicOutputs[0].value === 777n;

    nine_field_bound_params_ok = structuralOk && roundTripOk;
    if (!nine_field_bound_params_ok) {
      nineFieldDetail = `structuralOk=${structuralOk} (order=${JSON.stringify(actualOrder)}) roundTripOk=${roundTripOk}`;
    }
  } catch (err) {
    nineFieldDetail = err?.stack ?? String(err);
  }
}

const ok = typecheck_ok && tx_tests_ok && nine_field_bound_params_ok;
const result = { ok, nine_field_bound_params_ok, typecheck_ok, tx_tests_ok };
if (!ok) {
  result.detail = { typecheck: typecheck.ok ? undefined : typecheck.detail, tx: tx.ok ? undefined : tx.detail, nineField: nineFieldDetail };
}
console.log(JSON.stringify(result));
process.exit(ok ? 0 : 1);
