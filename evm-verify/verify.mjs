import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import solc from "solc";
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
const CONTRACTS_DIR = path.join(ROOT, "contracts");
const RUST_VECTORS_BIN = path.join(ROOT, "target", "release", "examples", "evm_vectors");

function compileContracts() {
  const sources = {};
  for (const file of ["WOTSPlus128.sol", "QVault.sol", "QVaultFactory.sol"]) {
    sources[file] = { content: fs.readFileSync(path.join(CONTRACTS_DIR, file), "utf8") };
  }
  const input = {
    language: "Solidity",
    sources,
    settings: {
      evmVersion: "cancun",
      optimizer: { enabled: true, runs: 200 },
      outputSelection: {
        "*": { "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"] },
      },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors || []).filter((e) => e.severity === "error");
  const warnings = (output.errors || []).filter((e) => e.severity === "warning");

  if (errors.length > 0) {
    for (const e of errors) console.error("SOLC ERROR:", e.formattedMessage);
    process.exit(1);
  }
  if (warnings.length > 0) {
    for (const w of warnings) console.warn("SOLC WARNING:", w.formattedMessage);
    throw new Error(`Expected 0 Solidity warnings, got ${warnings.length}`);
  }

  return {
    QVault: output.contracts["QVault.sol"]["QVault"],
    QVaultFactory: output.contracts["QVaultFactory.sol"]["QVaultFactory"],
  };
}

function runRustVectors(args) {
  const out = execFileSync(RUST_VECTORS_BIN, args, { encoding: "utf8" });
  return JSON.parse(out.trim());
}

function decodeAddressWord(hexStr) {
  const clean = hexStr.replace(/^0x/, "").padStart(64, "0");
  return "0x" + clean.slice(24, 64);
}

function decodeUintWord(hexStr) {
  return BigInt(hexStr);
}

async function runSuite(hardforkName, hardforkEnum) {
  const compiled = compileContracts();
  const common = new Common({ chain: Mainnet, hardfork: hardforkEnum });
  const vm = await createVM({ common });

  // Relayer account — pays EVM gas only; holds ZERO authority on QVault!
  const relayerPriv = hexToBytes("0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
  const relayerAddr = createAddressFromPrivateKey(relayerPriv);
  await vm.stateManager.putAccount(relayerAddr, new Account(0n, 100n * 10n ** 18n));

  let blockNumber = 21_500_000n;
  let timestamp = 1_796_286_000n;

  function makeBlock() {
    return createBlock({ header: { number: blockNumber, timestamp, gasLimit: 30_000_000n } }, { common });
  }

  async function sendTx({ to, data, value = 0n }) {
    const senderAcct = await vm.stateManager.getAccount(relayerAddr);
    const tx = createLegacyTx(
      {
        nonce: senderAcct ? senderAcct.nonce : 0n,
        gasPrice: 100n,
        gasLimit: 8_000_000n,
        to: to ? createAddressFromString(to) : undefined,
        value,
        data: hexToBytes(data || "0x"),
      },
      { common }
    ).sign(relayerPriv);

    const res = await runTx(vm, { tx, block: makeBlock(), skipHardForkValidation: true });
    const exec = res.execResult;
    const reverted = Boolean(exec.exceptionError);
    const errSelector =
      reverted && exec.returnValue && exec.returnValue.length >= 4
        ? bytesToHex(exec.returnValue.slice(0, 4))
        : null;
    return {
      reverted,
      errSelector,
      totalGas: res.totalGasSpent,
      execGas: exec.executionGasUsed,
      returnHex: bytesToHex(exec.returnValue),
      createdAddress: res.createdAddress ? res.createdAddress.toString() : null,
    };
  }

  async function staticCallWithGas(to, data) {
    const res = await vm.evm.runCall({
      to: createAddressFromString(to),
      caller: relayerAddr,
      data: hexToBytes(data),
      block: makeBlock(),
      gasLimit: 5_000_000n,
      isStatic: true,
    });
    if (res.execResult.exceptionError) {
      throw new Error(`staticCall reverted: ${res.execResult.exceptionError.error}`);
    }
    return {
      returnHex: bytesToHex(res.execResult.returnValue),
      execGas: Number(res.execResult.executionGasUsed),
    };
  }

  async function getBalance(addrHex) {
    const acct = await vm.stateManager.getAccount(createAddressFromString(addrHex));
    return acct ? acct.balance : 0n;
  }

  // 1. Deploy QVaultFactory
  const depFactory = await sendTx({ data: "0x" + compiled.QVaultFactory.evm.bytecode.object });
  if (depFactory.reverted || !depFactory.createdAddress) throw new Error("Factory deploy failed");
  const factoryAddr = depFactory.createdAddress;

  // 2. Generate 1,024-leaf XMSS spending tree + 16-leaf recovery tree OFFLINE in Rust
  const init = runRustVectors(["init", "--chain-id", "1", "--depth", "10"]);
  const errSel = init.error_selectors;
  const recoveryDelay = 2 * 24 * 3600;

  // 3. Predict counterfactual CREATE2 vault address BEFORE deploying
  const predictedVault = decodeAddressWord(
    (await staticCallWithGas(factoryAddr, init.compute_vault_calldata)).returnHex
  );

  // 4. Send 5 ETH to the counterfactual address BEFORE QVault is deployed!
  const fundPre = await sendTx({ to: predictedVault, value: 5n * 10n ** 18n });
  if (fundPre.reverted) throw new Error("Pre-deploy counterfactual funding failed");

  // 5. Deploy QVault via QVaultFactory CREATE2 and verify exact address + preserved balance
  const depVault = await sendTx({ to: factoryAddr, data: init.deploy_vault_calldata });
  if (depVault.reverted) throw new Error("QVault CREATE2 deploy failed");
  const deployedVault = decodeAddressWord(depVault.returnHex);
  if (deployedVault.toLowerCase() !== predictedVault.toLowerCase()) {
    throw new Error(`CREATE2 mismatch: predicted ${predictedVault}, got ${deployedVault}`);
  }
  if ((await getBalance(deployedVault)) !== 5n * 10n ** 18n) {
    throw new Error("Counterfactual balance mismatch after deploy");
  }

  // 6. Generate REAL Rust-signed ABI calldata for all on-chain scenarios targeting `deployedVault`
  const recipient = "0x000000000000000000000000000000000000beef";
  const vec = runRustVectors([
    "vectors",
    "--chain-id", "1",
    "--depth", "10",
    "--salt", init.vault_salt,
    "--vault", deployedVault,
    "--recipient", recipient,
  ]);

  const gasReport = {};

  // Check 1: Direct low-value ETH transfer (0.1 ETH, leaf #0)
  const tx1 = await sendTx({ to: deployedVault, data: vec.direct_exec_calldata });
  if (tx1.reverted) throw new Error(`Check 1 failed: ${tx1.errSelector}`);
  if ((await getBalance(recipient)) !== 100_000_000_000_000_000n) {
    throw new Error("Recipient did not receive 0.1 ETH");
  }
  gasReport.directExecuteTotalGas = Number(tx1.totalGas);
  gasReport.directExecuteExecGas = Number(tx1.execGas);

  // Check 2: Replay attack (reuse leaf #0) MUST REVERT with LeafAlreadyUsed
  const tx2 = await sendTx({ to: deployedVault, data: vec.direct_exec_calldata });
  if (!tx2.reverted || tx2.errSelector !== errSel.LeafAlreadyUsed) {
    throw new Error(`Check 2 failed: expected LeafAlreadyUsed (${errSel.LeafAlreadyUsed}), got ${tx2.errSelector}`);
  }

  // Check 3: High-value ETH transfer (1.0 ETH) WITHOUT commit MUST REVERT with CommitRequiredForHighValue
  const tx3 = await sendTx({ to: deployedVault, data: vec.high_val_no_commit_calldata });
  if (!tx3.reverted || tx3.errSelector !== errSel.CommitRequiredForHighValue) {
    throw new Error(`Check 3 failed: expected CommitRequiredForHighValue, got ${tx3.errSelector}`);
  }

  // Check 4: Phase 1 commitIntent in Block N
  const tx4 = await sendTx({ to: deployedVault, data: vec.phase1_commit_calldata });
  if (tx4.reverted) throw new Error(`Check 4 commitIntent failed: ${tx4.errSelector}`);
  gasReport.commitIntentTotalGas = Number(tx4.totalGas);

  // Check 5: Phase 2 execute in SAME Block N MUST REVERT with CommitmentTooFresh
  const tx5 = await sendTx({ to: deployedVault, data: vec.phase2_exec_calldata });
  if (!tx5.reverted || tx5.errSelector !== errSel.CommitmentTooFresh) {
    throw new Error(`Check 5 failed: expected CommitmentTooFresh, got ${tx5.errSelector}`);
  }

  // Check 6: Advance Block N -> N+1; Phase 2 execute 1.0 ETH MUST SUCCEED
  blockNumber += 1n;
  const tx6 = await sendTx({ to: deployedVault, data: vec.phase2_exec_calldata });
  if (tx6.reverted) throw new Error(`Check 6 phase2 execute failed: ${tx6.errSelector}`);
  if ((await getBalance(recipient)) !== 1_100_000_000_000_000_000n) {
    throw new Error("Recipient balance mismatch after Phase 2 execute");
  }
  gasReport.commitRevealExecuteTotalGas = Number(tx6.totalGas);

  // Check 7: EIP-1271 read-only post-quantum signature check + pure verifyView gas
  const eipRes = await staticCallWithGas(deployedVault, vec.eip1271_calldata);
  if (!eipRes.returnHex.startsWith("0x1626ba7e")) {
    throw new Error(`Check 7 EIP-1271 failed: expected 0x1626ba7e, got ${eipRes.returnHex}`);
  }
  gasReport.eip1271VerifyExecGas = eipRes.execGas;

  const vvRes = await staticCallWithGas(deployedVault, vec.verify_view_calldata);
  if (decodeUintWord(vvRes.returnHex) !== 1n) {
    throw new Error("verifyView returned false");
  }
  gasReport.pureWotsXmssVerifyExecGas = vvRes.execGas;

  // Check 8: Rotate XMSS root Epoch #0 -> Epoch #1 (leaf #2)
  const tx8 = await sendTx({ to: deployedVault, data: vec.rotate_root_calldata });
  if (tx8.reverted) throw new Error(`Check 8 rotateRoot failed: ${tx8.errSelector}`);
  gasReport.rotateRootTotalGas = Number(tx8.totalGas);

  const epochAfterRot = decodeUintWord(
    (await staticCallWithGas(deployedVault, init.root_epoch_calldata)).returnHex
  );
  if (epochAfterRot !== 1n) throw new Error(`Expected rootEpoch=1, got ${epochAfterRot}`);

  // Check 9: Post-rotation ETH transfer on Epoch #1 (leaf #0 of new tree, existing recipient)
  const tx9 = await sendTx({ to: deployedVault, data: vec.epoch1_exec_calldata });
  if (tx9.reverted) throw new Error(`Check 9 epoch1 execute failed: ${tx9.errSelector}`);
  if ((await getBalance(recipient)) !== 1_150_000_000_000_000_000n) {
    throw new Error("Recipient balance mismatch after Epoch #1 execute");
  }
  gasReport.existingRecipientFirstLeafTotalGas = Number(tx9.totalGas);

  // Check 10: Hash-locked Emergency Quantum Freeze + verify spend blocked
  const tx10 = await sendTx({ to: deployedVault, data: vec.freeze_calldata });
  if (tx10.reverted) throw new Error(`Check 10 emergencyFreeze failed: ${tx10.errSelector}`);
  gasReport.emergencyFreezeTotalGas = Number(tx10.totalGas);

  const tx10b = await sendTx({ to: deployedVault, data: vec.frozen_blocked_exec_calldata });
  if (!tx10b.reverted || tx10b.errSelector !== errSel.VaultIsFrozen) {
    throw new Error(`Check 10b failed: expected VaultIsFrozen, got ${tx10b.errSelector}`);
  }

  // Check 11: Cold-storage XMSS Recovery -> timelock check -> finalize -> post-recovery spend!
  const tx11a = await sendTx({ to: deployedVault, data: vec.initiate_recovery_calldata });
  if (tx11a.reverted) throw new Error(`Check 11a initiateRecovery failed: ${tx11a.errSelector}`);
  gasReport.initiateRecoveryTotalGas = Number(tx11a.totalGas);

  const tx11b = await sendTx({ to: deployedVault, data: vec.finalize_recovery_calldata });
  if (!tx11b.reverted || tx11b.errSelector !== errSel.RecoveryNotReady) {
    throw new Error(`Check 11b failed: expected RecoveryNotReady, got ${tx11b.errSelector}`);
  }

  timestamp += BigInt(recoveryDelay + 1);
  const tx11c = await sendTx({ to: deployedVault, data: vec.finalize_recovery_calldata });
  if (tx11c.reverted) throw new Error(`Check 11c finalizeRecovery failed: ${tx11c.errSelector}`);
  gasReport.finalizeRecoveryTotalGas = Number(tx11c.totalGas);

  const tx11d = await sendTx({ to: deployedVault, data: vec.post_recovery_exec_calldata });
  if (tx11d.reverted) throw new Error(`Check 11d post-recovery execute failed: ${tx11d.errSelector}`);
  if ((await getBalance(recipient)) !== 1_170_000_000_000_000_000n) {
    throw new Error("Final recipient balance mismatch");
  }

  return {
    hardfork: hardforkName,
    qvaultBytecodeBytes: compiled.QVault.evm.deployedBytecode.object.length / 2,
    factoryDeployGas: Number(depFactory.totalGas),
    vaultDeployGas: Number(depVault.totalGas),
    treeDepth: 10,
    signatureBytes: vec.sig0_bytes,
    rustTreeGenMs: Number(init.tree_gen_ms.toFixed(2)),
    ...gasReport,
  };
}

const cancun = await runSuite("Cancun", Hardfork.Cancun);
const prague = await runSuite("Prague (Pectra / EIP-7623)", Hardfork.Prague);

console.log("\n=== QVAULT REAL SOLIDITY + RUST CROSS-LANGUAGE EVM VERIFICATION: 11/11 PASSED ===");
console.log(JSON.stringify({ cancun, prague }, null, 2));
