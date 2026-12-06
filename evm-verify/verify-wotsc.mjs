import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import solc from "solc";
import { Common, Mainnet, Hardfork } from "@ethereumjs/common";
import { createVM, runTx } from "@ethereumjs/vm";
import { createLegacyTx } from "@ethereumjs/tx";
import { createBlock } from "@ethereumjs/block";
import { Account, createAddressFromPrivateKey, hexToBytes, bytesToHex } from "@ethereumjs/util";

const repoRoot = path.resolve(import.meta.dirname, "..");
const wotscSrc = fs.readFileSync(path.join(repoRoot, "contracts/WOTSPlusC128.sol"), "utf8");

const harnessSrc = `// SPDX-License-Identifier: AGPL-3.0-or-later
pragma solidity ^0.8.28;
import "./WOTSPlusC128.sol";

contract WotsCBenchVault {
    bytes32 public immutable xmssRoot;
    bytes32 public immutable vaultSalt;
    uint8 public immutable treeDepth;
    uint32 public rootEpoch;
    mapping(uint32 => mapping(uint256 => uint256)) public usedLeafBitmap;

    constructor(bytes32 _root, bytes32 _salt, uint8 _depth) {
        xmssRoot = _root;
        vaultSalt = _salt;
        treeDepth = _depth;
    }

    function verifyView(
        address vaultAddr,
        uint32 leafIndex,
        bytes32 randomizer,
        uint32 counter,
        bytes32 actionHash,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof
    ) public view returns (bool) {
        WOTSPlusC128.SigMeta memory meta = WOTSPlusC128.SigMeta(leafIndex, randomizer, counter);
        return _recover(vaultAddr, actionHash, meta, wotsSig, merkleProof) == xmssRoot;
    }

    function _recover(
        address vaultAddr,
        bytes32 actionHash,
        WOTSPlusC128.SigMeta memory meta,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof
    ) internal view returns (bytes32) {
        return WOTSPlusC128.recoverRoot(
            block.chainid,
            vaultAddr,
            vaultSalt,
            rootEpoch,
            treeDepth,
            actionHash,
            meta,
            wotsSig,
            merkleProof
        );
    }

    function verifyAndBurn(
        address vaultAddr,
        uint32 leafIndex,
        bytes32 randomizer,
        uint32 counter,
        bytes32 actionHash,
        bytes calldata wotsSig,
        bytes32[] calldata merkleProof
    ) external returns (bool) {
        require(verifyView(vaultAddr, leafIndex, randomizer, counter, actionHash, wotsSig, merkleProof), "bad sig");
        uint256 word = usedLeafBitmap[rootEpoch][leafIndex >> 8];
        uint256 mask = uint256(1) << (leafIndex & 0xFF);
        require((word & mask) == 0, "leaf used");
        usedLeafBitmap[rootEpoch][leafIndex >> 8] = word | mask;
        return true;
    }
}
`;

function pad32Hex(h) {
  return h.replace(/^0x/, "").padStart(64, "0");
}
function u256Hex(n) {
  return BigInt(n).toString(16).padStart(64, "0");
}
function encodeCall(selectorHex, vec, counterOverride = null) {
  const sigHex = vec.wots_sig.replace(/^0x/, "");
  const sigPadded = sigHex.padEnd(Math.ceil(sigHex.length / 64) * 64, "0");
  const headWords = 7;
  const sigOffset = headWords * 32; // 224
  const proofOffset = sigOffset + 32 + sigPadded.length / 2;
  const proofHex = vec.merkle_proof.map(pad32Hex).join("");
  return (
    "0x" +
    selectorHex +
    pad32Hex(vec.vault_addr) +
    u256Hex(vec.leaf_index) +
    pad32Hex(vec.randomizer) +
    u256Hex(counterOverride ?? vec.counter) +
    pad32Hex(vec.action_hash) +
    u256Hex(sigOffset) +
    u256Hex(proofOffset) +
    u256Hex(sigHex.length / 2) +
    sigPadded +
    u256Hex(vec.merkle_proof.length) +
    proofHex
  );
}

const input = {
  language: "Solidity",
  sources: {
    "WOTSPlusC128.sol": { content: wotscSrc },
    "WotsCBenchVault.sol": { content: harnessSrc },
  },
  settings: {
    evmVersion: "cancun",
    optimizer: { enabled: true, runs: 200 },
    outputSelection: { "*": { "*": ["evm.bytecode.object", "evm.methodIdentifiers"] } },
  },
};

const compiled = JSON.parse(solc.compile(JSON.stringify(input)));
const errs = (compiled.errors || []).filter((e) => e.severity === "error");
if (errs.length) {
  console.error(errs);
  process.exit(1);
}
const contractOut = compiled.contracts["WotsCBenchVault.sol"].WotsCBenchVault;
const bytecode = contractOut.evm.bytecode.object;
const ids = contractOut.evm.methodIdentifiers;
const binPath = path.join(repoRoot, "target/release/examples/wotsc_vectors");
const vec = JSON.parse(execFileSync(binPath, { encoding: "utf8" }));

const VIEW_SIG = ids["verifyView(address,uint32,bytes32,uint32,bytes32,bytes,bytes32[])"];
const BURN_SIG = ids["verifyAndBurn(address,uint32,bytes32,uint32,bytes32,bytes,bytes32[])"];

async function runOnFork(hardforkName, hf) {
  const common = new Common({ chain: Mainnet, hardfork: hf });
  const vm = await createVM({ common });
  const pk = hexToBytes("0x1111111111111111111111111111111111111111111111111111111111111111");
  const sender = createAddressFromPrivateKey(pk);
  await vm.stateManager.putAccount(sender, new Account(0n, 100n * 10n ** 18n));

  let nonce = 0n;
  const block = createBlock({ header: { number: 22_000_000n, timestamp: 1_760_000_000n, gasLimit: 30_000_000n } }, { common });

  const deployData = "0x" + bytecode + pad32Hex(vec.xmss_root) + pad32Hex(vec.vault_salt) + u256Hex(vec.depth);
  const deployTx = createLegacyTx({ nonce: nonce++, gasPrice: 1_000_000_000n, gasLimit: 5_000_000n, data: hexToBytes(deployData) }, { common }).sign(pk);
  const depRes = await runTx(vm, { tx: deployTx, block });
  if (depRes.execResult.exceptionError) throw depRes.execResult.exceptionError;
  const contractAddr = depRes.createdAddress;

  // 1. Pure verifyView gas
  const viewCd = encodeCall(VIEW_SIG, vec);
  const callRes = await vm.evm.runCall({
    to: contractAddr,
    caller: sender,
    data: hexToBytes(viewCd),
    gasLimit: 2_000_000n,
    isStatic: true,
    block,
  });
  if (callRes.execResult.exceptionError) throw callRes.execResult.exceptionError;
  const retVal = BigInt(bytesToHex(callRes.execResult.returnValue));
  if (retVal !== 1n) throw new Error("WOTS+C-128 Rust vector failed Solidity verifyView!");
  const verifyViewGas = Number(callRes.execResult.executionGasUsed);

  // 2. Tampered counter MUST fail (InvalidTargetSum revert or false)
  const badCd = encodeCall(VIEW_SIG, vec, vec.counter + 1);
  const badRes = await vm.evm.runCall({
    to: contractAddr,
    caller: sender,
    data: hexToBytes(badCd),
    gasLimit: 2_000_000n,
    isStatic: true,
    block,
  });
  if (!badRes.execResult.exceptionError && BigInt(bytesToHex(badRes.execResult.returnValue)) === 1n) {
    throw new Error("Tampered counter unexpectedly verified!");
  }

  // 3. Full tx verifyAndBurn (21k base + calldata + EIP-7623 floor + verify + SSTORE burn)
  const burnCd = encodeCall(BURN_SIG, vec);
  const curNonce1 = (await vm.stateManager.getAccount(sender)).nonce;
  const burnTx = createLegacyTx({
    nonce: curNonce1,
    to: contractAddr,
    gasPrice: 1_000_000_000n,
    gasLimit: 2_000_000n,
    data: hexToBytes(burnCd),
  }, { common }).sign(pk);
  const burnRes = await runTx(vm, { tx: burnTx, block });
  if (burnRes.execResult.exceptionError) throw burnRes.execResult.exceptionError;
  const verifyAndBurnTxGas = Number(burnRes.totalGasSpent);

  // 4. Replay burned leaf MUST revert
  const curNonce2 = (await vm.stateManager.getAccount(sender)).nonce;
  const replayTx = createLegacyTx({
    nonce: curNonce2,
    to: contractAddr,
    gasPrice: 1_000_000_000n,
    gasLimit: 2_000_000n,
    data: hexToBytes(burnCd),
  }, { common }).sign(pk);
  const replayRes = await runTx(vm, { tx: replayTx, block });
  if (!replayRes.execResult.exceptionError) throw new Error("Replay on burned leaf did not revert!");

  return { hardfork: hardforkName, verifyViewGas, verifyAndBurnTxGas };
}

const cancun = await runOnFork("Cancun", Hardfork.Cancun);
const prague = await runOnFork("Prague (EIP-7623)", Hardfork.Prague);

// 5. Verify Browser WASM (`assets/qvault.wasm` -> `wotsc_sign_and_verify`) directly against Solidity `WOTSPlusC128.sol`!
const wasmBytes = fs.readFileSync(path.join(repoRoot, "assets/qvault.wasm"));
const { instance: wasmInst } = await WebAssembly.instantiate(wasmBytes, {});
const { memory, qvault_alloc, qvault_free, qvault_exec, qvault_last_len } = wasmInst.exports;
const enc = new TextEncoder();
const dec = new TextDecoder();
function wasmCall(payload) {
  const reqBytes = enc.encode(JSON.stringify(payload));
  const reqPtr = qvault_alloc(reqBytes.length);
  new Uint8Array(memory.buffer, reqPtr, reqBytes.length).set(reqBytes);
  const outPtr = qvault_exec(reqPtr, reqBytes.length);
  const outLen = qvault_last_len();
  const str = dec.decode(new Uint8Array(memory.buffer, outPtr, outLen));
  qvault_free(reqPtr, reqBytes.length);
  qvault_free(outPtr, outLen);
  const parsed = JSON.parse(str);
  if (parsed.error) throw new Error(`WASM error: ${parsed.error}`);
  return parsed;
}

const tWasm0 = performance.now();
const wasmVec = wasmCall({
  op: "wotsc_sign_and_verify",
  chain_id: 1,
  vault_address: "0x0000000000000000000000000000000000009001",
  vault_salt_hex: "0x" + "55".repeat(32),
  root_epoch: 0,
  tree_depth: 10,
  master_seed_hex: "0x" + "42".repeat(32),
  leaf_index: 7,
  randomizer_hex: "0x" + "77".repeat(32),
  action_hash_hex: "0x" + "aa".repeat(32),
});
const wasmTotalMs = Number((performance.now() - tWasm0).toFixed(1));
if (wasmVec.digit_sum !== 200 || wasmVec.constant_verifier_hashes !== 122) {
  throw new Error("WASM WOTS+C-128 invariant mismatch");
}

async function runWasmVectorOnPrague(wvec) {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Prague });
  const vm = await createVM({ common });
  const pk = hexToBytes("0x2222222222222222222222222222222222222222222222222222222222222222");
  const sender = createAddressFromPrivateKey(pk);
  await vm.stateManager.putAccount(sender, new Account(0n, 100n * 10n ** 18n));
  const block = createBlock({ header: { number: 22_000_000n, timestamp: 1_760_000_000n, gasLimit: 30_000_000n } }, { common });

  const deployData = "0x" + bytecode + pad32Hex(wvec.xmss_root) + pad32Hex(wvec.vault_salt) + u256Hex(wvec.depth);
  const deployTx = createLegacyTx({ nonce: 0n, gasPrice: 1_000_000_000n, gasLimit: 5_000_000n, data: hexToBytes(deployData) }, { common }).sign(pk);
  const depRes = await runTx(vm, { tx: deployTx, block });
  if (depRes.execResult.exceptionError) throw depRes.execResult.exceptionError;
  const contractAddr = depRes.createdAddress;

  const viewCd = encodeCall(VIEW_SIG, wvec);
  const callRes = await vm.evm.runCall({
    to: contractAddr,
    caller: sender,
    data: hexToBytes(viewCd),
    gasLimit: 2_000_000n,
    isStatic: true,
    block,
  });
  if (callRes.execResult.exceptionError) throw callRes.execResult.exceptionError;
  if (BigInt(bytesToHex(callRes.execResult.returnValue)) !== 1n) {
    throw new Error("Browser WASM WOTS+C-128 signature failed Solidity verifyView on Prague EVM!");
  }
  return {
    verifiedOnPragueEvm: true,
    verifyViewGas: Number(callRes.execResult.executionGasUsed),
    wasmDepth10KeygenPlusSignMs: wasmTotalMs,
    groundCounter: wvec.counter,
  };
}

const browserWasmPrague = await runWasmVectorOnPrague(wasmVec);
// Exact 122 chain hashes = constant WOTS gas; Merkle switch branch varies by <=10 gas per odd leafIndex bit (<=100 gas at depth 10).
if (Math.abs(browserWasmPrague.verifyViewGas - cancun.verifyViewGas) > 100) {
  throw new Error(
    `Unexpected verifyViewGas drift: native=${cancun.verifyViewGas}, wasm=${browserWasmPrague.verifyViewGas}`
  );
}

console.log(
  JSON.stringify(
    {
      scheme: "QVault WOTS+C-128 (Lean-4-Verified Target-Sum Incomparable Encoding)",
      params: {
        w: 8,
        L: 46,
        T: 200,
        constantVerifierHashes: 122,
        entropyBits: 128.17,
        sigBytes: vec.sig_bytes,
        totalProofBytes: vec.total_proof_bytes,
      },
      rustBench: {
        depth10KeygenMs: Number(vec.keygen_ms.toFixed(1)),
        signWithGrindMs: Number(vec.sign_ms.toFixed(2)),
        groundCounter: vec.counter,
      },
      cancun,
      prague,
      browserWasmPrague,
      vsPreviousWotsPlus128: {
        oldVerifyViewGas: 47795,
        newVerifyViewGas: cancun.verifyViewGas,
        gasSaved: 47795 - cancun.verifyViewGas,
        pctReduction: Number((((47795 - cancun.verifyViewGas) / 47795) * 100).toFixed(1)),
        eip7623Penalty: prague.verifyAndBurnTxGas - cancun.verifyAndBurnTxGas,
      },
    },
    null,
    2
  )
);
