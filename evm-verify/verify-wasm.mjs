import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { createVM, runTx } from "@ethereumjs/vm";
import { createLegacyTx } from "@ethereumjs/tx";
import { createBlock } from "@ethereumjs/block";
import { Common, Mainnet, Hardfork } from "@ethereumjs/common";
import {
  Account,
  createAddressFromPrivateKey,
  createAddressFromString,
  hexToBytes,
  bytesToHex,
} from "@ethereumjs/util";

const ROOT = path.resolve(import.meta.dirname, "..");
const wasmBytes = fs.readFileSync(path.join(ROOT, "assets", "qvault.wasm"));
const artifacts = JSON.parse(fs.readFileSync(path.join(ROOT, "contracts", "artifacts.json"), "utf8"));

const { instance } = await WebAssembly.instantiate(wasmBytes, {});
const { memory, qvault_alloc, qvault_free, qvault_exec, qvault_last_len } = instance.exports;
const enc = new TextEncoder();
const dec = new TextDecoder();

function wasmCall(payload) {
  const reqBytes = enc.encode(JSON.stringify(payload));
  const reqPtr = qvault_alloc(reqBytes.length);
  new Uint8Array(memory.buffer, reqPtr, reqBytes.length).set(reqBytes);
  const outPtr = qvault_exec(reqPtr, reqBytes.length);
  const outLen = qvault_last_len();
  const respStr = dec.decode(new Uint8Array(memory.buffer, outPtr, outLen));
  qvault_free(reqPtr, reqBytes.length);
  qvault_free(outPtr, outLen);
  const parsed = JSON.parse(respStr);
  if (parsed.error) throw new Error(`WASM error: ${parsed.error}`);
  return parsed;
}

const common = new Common({ chain: Mainnet, hardfork: Hardfork.Prague });
const vm = await createVM({ common });

const relayerPriv = hexToBytes("0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
const relayerAddr = createAddressFromPrivateKey(relayerPriv);
await vm.stateManager.putAccount(relayerAddr, new Account(0n, 50n * 10n ** 18n));

let blockNumber = 22_000_000n;
let timestamp = 1_796_290_000n;
const makeBlock = () => createBlock({ header: { number: blockNumber, timestamp, gasLimit: 30_000_000n } }, { common });

async function sendTx({ to, data, value = 0n }) {
  const acct = await vm.stateManager.getAccount(relayerAddr);
  const tx = createLegacyTx(
    {
      nonce: acct ? acct.nonce : 0n,
      gasPrice: 100n,
      gasLimit: 8_000_000n,
      to: to ? createAddressFromString(to) : undefined,
      value,
      data: hexToBytes(data || "0x"),
    },
    { common }
  ).sign(relayerPriv);
  const res = await runTx(vm, { tx, block: makeBlock(), skipHardForkValidation: true });
  if (res.execResult.exceptionError) {
    throw new Error(`Tx reverted: ${res.execResult.exceptionError.error} (${bytesToHex(res.execResult.returnValue)})`);
  }
  return {
    totalGas: Number(res.totalGasSpent),
    createdAddress: res.createdAddress ? res.createdAddress.toString() : null,
  };
}

async function getBalance(addrHex) {
  const acct = await vm.stateManager.getAccount(createAddressFromString(addrHex));
  return acct ? acct.balance : 0n;
}

// 1. Build 1,024-leaf XMSS vault 100% inside browser WASM module!
const masterSeed = "0x" + "11".repeat(32);
const recoverySeed = "0x" + "22".repeat(32);
const freezeSecret = "0x" + "33".repeat(32);
const vaultSalt = "0x" + "44".repeat(32);

const t0 = performance.now();
const built = wasmCall({
  op: "build_vault",
  chain_id: 1,
  tree_depth: 10,
  recovery_tree_depth: 4,
  master_seed_hex: masterSeed,
  recovery_seed_hex: recoverySeed,
  freeze_secret_hex: freezeSecret,
  vault_salt_hex: vaultSalt,
  commit_threshold_wei: "500000000000000000",
  min_commit_delay: 1,
  recovery_delay_seconds: 172800,
  qvault_creation_code_hex: artifacts.QVault.bytecode,
});
const wasmTreeGenMs = Number((performance.now() - t0).toFixed(2));

// 2. Direct 1-click browser deploy (zero factory needed!)
const dep = await sendTx({ data: built.direct_deploy_bytecode });
const vaultAddr = dep.createdAddress;
if (!vaultAddr) throw new Error("Direct QVault deploy returned no address");

// 3. Fund vault with 3 ETH
await sendTx({ to: vaultAddr, value: 3n * 10n ** 18n });

const recipient = "0x000000000000000000000000000000000000cafe";
const commitSalt = "0x" + "55".repeat(32);

// 4. Phase 1 Commit (1.0 ETH >= 0.5 ETH threshold)
const c1 = wasmCall({
  op: "compute_commit",
  chain_id: 1,
  vault_address: vaultAddr,
  vault_salt_hex: vaultSalt,
  root_epoch: 0,
  to: recipient,
  value_wei: "1000000000000000000",
  data_hex: "0x",
  deadline: 0,
  commit_salt_hex: commitSalt,
});
await sendTx({ to: vaultAddr, data: c1.commit_calldata });
blockNumber += 1n;

// 5. Phase 2 Execute (signed 100% inside WASM!)
const t1 = performance.now();
const s1 = wasmCall({
  op: "sign_execute",
  chain_id: 1,
  vault_address: vaultAddr,
  vault_salt_hex: vaultSalt,
  root_epoch: 0,
  tree_depth: 10,
  master_seed_hex: masterSeed,
  leaf_index: 0,
  randomizer_hex: "0x" + "aa".repeat(32),
  to: recipient,
  value_wei: "1000000000000000000",
  data_hex: "0x",
  deadline: 0,
  commit_salt_hex: commitSalt,
});
const wasmSignMs = Number((performance.now() - t1).toFixed(2));
const execTx = await sendTx({ to: vaultAddr, data: s1.execute_calldata });
if ((await getBalance(recipient)) !== 1_000_000_000_000_000_000n) {
  throw new Error("Recipient did not receive 1.0 ETH from WASM-signed tx");
}

// 6. Rotate XMSS root Epoch #0 -> Epoch #1 (signed inside WASM!)
const masterSeed1 = "0x" + "66".repeat(32);
const freezeSecret1 = "0x" + "77".repeat(32);
const rot = wasmCall({
  op: "sign_rotate",
  chain_id: 1,
  vault_address: vaultAddr,
  vault_salt_hex: vaultSalt,
  root_epoch: 0,
  tree_depth: 10,
  master_seed_hex: masterSeed,
  leaf_index: 1,
  randomizer_hex: "0x" + "bb".repeat(32),
  new_master_seed_hex: masterSeed1,
  new_tree_depth: 10,
  new_freeze_secret_hex: freezeSecret1,
  deadline: 0,
});
const rotTx = await sendTx({ to: vaultAddr, data: rot.rotate_calldata });

// 7. Emergency Quantum Freeze (encoded inside WASM!)
const frz = wasmCall({ op: "encode_freeze", freeze_secret_hex: freezeSecret1 });
const frzTx = await sendTx({ to: vaultAddr, data: frz.freeze_calldata });

// 8. Cold-storage XMSS Recovery -> Epoch #2 + post-recovery spend (signed inside WASM!)
const masterSeed2 = "0x" + "88".repeat(32);
const freezeSecret2 = "0x" + "99".repeat(32);
const rec = wasmCall({
  op: "sign_recovery",
  chain_id: 1,
  vault_address: vaultAddr,
  vault_salt_hex: vaultSalt,
  current_root_epoch: 1,
  recovery_epoch: 1_000_000,
  recovery_tree_depth: 4,
  recovery_seed_hex: recoverySeed,
  recovery_leaf_index: 0,
  randomizer_hex: "0x" + "cc".repeat(32),
  new_master_seed_hex: masterSeed2,
  new_tree_depth: 10,
  new_freeze_secret_hex: freezeSecret2,
});
await sendTx({ to: vaultAddr, data: rec.initiate_recovery_calldata });
timestamp += 172801n;
await sendTx({ to: vaultAddr, data: rec.finalize_recovery_calldata });

const s2 = wasmCall({
  op: "sign_execute",
  chain_id: 1,
  vault_address: vaultAddr,
  vault_salt_hex: vaultSalt,
  root_epoch: 2,
  tree_depth: 10,
  master_seed_hex: masterSeed2,
  leaf_index: 0,
  randomizer_hex: "0x" + "dd".repeat(32),
  to: recipient,
  value_wei: "250000000000000000",
  data_hex: "0x",
  deadline: 0,
  commit_salt_hex: "",
});
await sendTx({ to: vaultAddr, data: s2.execute_calldata });
if ((await getBalance(recipient)) !== 1_250_000_000_000_000_000n) {
  throw new Error("Post-recovery WASM spend failed");
}

// 9. Verify 100% Browser WebCrypto <-> Rust CLI Keystore Interoperability!
const salt = new Uint8Array(16).fill(0x2a);
const nonce = new Uint8Array(12).fill(0x3b);
const pass = "browser-to-cli-quantum-pass";
const baseKey = await globalThis.crypto.subtle.importKey("raw", enc.encode(pass), "PBKDF2", false, ["deriveKey"]);
const aesKey = await globalThis.crypto.subtle.deriveKey(
  { name: "PBKDF2", salt, iterations: 10_000, hash: "SHA-256" },
  baseKey,
  { name: "AES-GCM", length: 256 },
  false,
  ["encrypt"]
);
const plain = enc.encode(
  JSON.stringify({
    master_seed_hex: masterSeed,
    recovery_seed_hex: recoverySeed,
    freeze_secret_hex: freezeSecret,
  })
);
const cipherBuf = await globalThis.crypto.subtle.encrypt(
  { name: "AES-GCM", iv: nonce, additionalData: enc.encode("QVAULT-KEYSTORE-V1"), tagLength: 128 },
  aesKey,
  plain
);
const browserKeystore = {
  format: "qvault-keystore-v1",
  vault_name: "Browser Interop Test",
  chain_id: 1,
  vault_address: vaultAddr,
  vault_salt: vaultSalt,
  xmss_root: built.xmss_root,
  tree_depth: 10,
  root_epoch: 0,
  recovery_root: built.recovery_root,
  recovery_tree_depth: 4,
  freeze_commitment: built.freeze_commitment,
  next_leaf_index: 0,
  used_leaves: [],
  kdf: "PBKDF2-HMAC-SHA256",
  kdf_iterations: 10_000,
  salt_b64: Buffer.from(salt).toString("base64"),
  nonce_b64: Buffer.from(nonce).toString("base64"),
  ciphertext_b64: Buffer.from(new Uint8Array(cipherBuf)).toString("base64"),
};
const ksTmp = `/tmp/qvault-browser-cli-interop-${process.pid}.json`;
fs.writeFileSync(ksTmp, JSON.stringify(browserKeystore, null, 2));
const cliSignOut = JSON.parse(
  execFileSync(
    path.join(ROOT, "target", "release", "qvault"),
    ["sign", "-k", ksTmp, "--passphrase", pass, "--to", recipient, "--amount", "0.1"],
    { encoding: "utf8" }
  )
);
fs.unlinkSync(ksTmp);
if (!cliSignOut.verified_locally || cliSignOut.leaf_index_burned !== 0) {
  throw new Error("Browser WebCrypto -> Rust CLI keystore interop failed");
}

// 10. Verify Browser WASM Safe{Wallet} PQ Guard (`safe_guard_setup` + `sign_safe_tx` + `encode_safe_freeze`) on Prague EVM!
const depGuard = await sendTx({ data: artifacts.QVaultSafeGuard.bytecode });
const guardAddr = depGuard.createdAddress;
const sgSetup = wasmCall({
  op: "safe_guard_setup",
  chain_id: 1,
  guard_address: guardAddr,
  safe_address: relayerAddr.toString(),
  tree_depth: 10,
  master_seed_hex: "0x" + "a1".repeat(32),
  vault_salt_hex: "0x" + "b2".repeat(32),
  freeze_secret_hex: "0x" + "c3".repeat(32),
  min_value_wei: "0",
  guard_all_calls: true,
  include_module_guard: true,
});
await sendTx({ to: guardAddr, data: sgSetup.configure_safe_calldata });
const sgSign = wasmCall({
  op: "sign_safe_tx",
  chain_id: 1,
  guard_address: guardAddr,
  safe_address: relayerAddr.toString(),
  vault_salt_hex: "0x" + "b2".repeat(32),
  root_epoch: 0,
  tree_depth: 10,
  master_seed_hex: "0x" + "a1".repeat(32),
  leaf_index: 0,
  randomizer_hex: "0x" + "d4".repeat(32),
  safe_nonce: 0,
  to: recipient,
  value_wei: "500000000000000000",
  data_hex: "0x",
  operation: 0,
  deadline: 0,
});
const sgApproveTx = await sendTx({ to: guardAddr, data: sgSign.approve_safe_tx_calldata });
const sgFreeze = wasmCall({
  op: "encode_safe_freeze",
  safe_address: relayerAddr.toString(),
  freeze_secret_hex: "0x" + "c3".repeat(32),
});
const sgFreezeTx = await sendTx({ to: guardAddr, data: sgFreeze.freeze_calldata });

console.log("=== QVAULT + SAFE GUARD BROWSER WASM <-> SOLIDITY 0.8.28 REAL EVM + CLI KEYSTORE INTEROP: ALL PASSED ===");
console.log(
  JSON.stringify(
    {
      wasmSizeBytes: wasmBytes.length,
      wasmDepth10TreeGenMs: wasmTreeGenMs,
      wasmSignWithTreeMs: wasmSignMs,
      directDeployGas: dep.totalGas,
      wasmCommitRevealExecuteGas: execTx.totalGas,
      wasmRotateRootGas: rotTx.totalGas,
      wasmEmergencyFreezeGas: frzTx.totalGas,
      wasmSafeGuardApproveGas: sgApproveTx.totalGas,
      wasmSafeGuardFreezeGas: sgFreezeTx.totalGas,
      deployedVault: vaultAddr,
      deployedSafeGuard: guardAddr,
    },
    null,
    2
  )
);
