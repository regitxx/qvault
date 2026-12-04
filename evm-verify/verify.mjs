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
  for (const file of ["WOTSPlus128.sol", "QVault.sol", "QVaultFactory.sol", "QVaultSafeGuard.sol"]) {
    sources[file] = { content: fs.readFileSync(path.join(CONTRACTS_DIR, file), "utf8") };
  }
  sources["MockSafe.sol"] = {
    content: `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
import "./QVaultSafeGuard.sol";

/// @notice Faithful Safe v1.3/v1.4/v1.5 execution mirror:
///         - Checks ERC-165 supportsInterface(0xe6d7a83a) on setGuard & (0x58401ed8) on setModuleGuard
///         - Increments nonce++ BEFORE calling guard.checkTransaction(...) (exact Safe.sol order!)
///         - Enforces moduleGuard.checkModuleTransaction(...) on execTransactionFromModule
contract MockSafe {
    uint256 public nonce;
    address public guard;
    address public moduleGuard;

    receive() external payable {}

    function setupGuard(address g, bytes calldata configureData) external {
        require(IERC165(g).supportsInterface(0xe6d7a83a), "GS300");
        require(IERC165(g).supportsInterface(0x58401ed8), "GS301");
        (bool ok, bytes memory ret) = g.call(configureData);
        require(ok, string(ret));
        guard = g;
        moduleGuard = g;
    }

    function setGuard(address g) external {
        require(msg.sender == address(this), "onlySelf");
        if (g != address(0)) require(IERC165(g).supportsInterface(0xe6d7a83a), "GS300");
        guard = g;
    }

    function execTransaction(address to, uint256 value, bytes calldata data, SafeOperation operation) external returns (bool success) {
        uint256 usedNonce = nonce++;
        bytes32 txHash = keccak256(abi.encode(to, value, keccak256(data), operation, usedNonce));
        if (guard != address(0)) {
            ITransactionGuard(guard).checkTransaction(
                to, value, data, operation, 0, 0, 0, address(0), payable(address(0)), "", msg.sender
            );
        }
        if (operation == SafeOperation.Call) {
            (success, ) = to.call{value: value}(data);
        } else {
            (success, ) = to.delegatecall(data);
        }
        require(success, "safeExecFailed");
        if (guard != address(0)) {
            ITransactionGuard(guard).checkAfterExecution(txHash, success);
        }
    }

    function execTransactionFromModule(address to, uint256 value, bytes calldata data, SafeOperation operation) external returns (bool success) {
        bytes32 modHash;
        if (moduleGuard != address(0)) {
            modHash = IModuleGuard(moduleGuard).checkModuleTransaction(to, value, data, operation, msg.sender);
        }
        if (operation == SafeOperation.Call) {
            (success, ) = to.call{value: value}(data);
        } else {
            (success, ) = to.delegatecall(data);
        }
        require(success, "modExecFailed");
        if (moduleGuard != address(0)) {
            IModuleGuard(moduleGuard).checkAfterModuleExecution(modHash, success);
        }
    }
}`,
  };
  sources["MockUSDC.sol"] = {
    content: `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;
contract MockUSDC {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}`,
  };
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
    QVaultSafeGuard: output.contracts["QVaultSafeGuard.sol"]["QVaultSafeGuard"],
    MockSafe: output.contracts["MockSafe.sol"]["MockSafe"],
    MockUSDC: output.contracts["MockUSDC.sol"]["MockUSDC"],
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

  // 1. Deploy QVaultFactory & MockUSDC
  const depFactory = await sendTx({ data: "0x" + compiled.QVaultFactory.evm.bytecode.object });
  if (depFactory.reverted || !depFactory.createdAddress) throw new Error("Factory deploy failed");
  const factoryAddr = depFactory.createdAddress;

  const depUsdc = await sendTx({ data: "0x" + compiled.MockUSDC.evm.bytecode.object });
  if (depUsdc.reverted || !depUsdc.createdAddress) throw new Error("MockUSDC deploy failed");
  const usdcAddr = depUsdc.createdAddress;

  // 2. Generate 1,024-leaf XMSS spending tree + 16-leaf recovery tree OFFLINE in Rust
  //    Configure relayerAddr as ERC-4337 EntryPoint to verify canonical validateUserOp!
  const init = runRustVectors([
    "init",
    "--chain-id", "1",
    "--depth", "10",
    "--entry-point", relayerAddr.toString(),
  ]);
  const errSel = init.error_selectors;
  const recoveryDelay = 2 * 24 * 3600;

  // 3. Predict counterfactual CREATE2 vault address BEFORE deploying
  const predictedVault = decodeAddressWord(
    (await staticCallWithGas(factoryAddr, init.compute_vault_calldata)).returnHex
  );

  // 4. Send 5 ETH + 10,000 MockUSDC to counterfactual address BEFORE QVault is deployed!
  const fundPre = await sendTx({ to: predictedVault, value: 5n * 10n ** 18n });
  if (fundPre.reverted) throw new Error("Pre-deploy counterfactual funding failed");

  // mint(address,uint256) selector = 0x40c10f19
  const mintCd =
    "0x40c10f19" +
    predictedVault.replace(/^0x/, "").padStart(64, "0") +
    (10_000_000_000n).toString(16).padStart(64, "0");
  const mintRes = await sendTx({ to: usdcAddr, data: mintCd });
  if (mintRes.reverted) throw new Error("MockUSDC mint failed");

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

  // 6. Generate REAL Rust-signed ABI calldata for all 14 on-chain scenarios targeting `deployedVault`
  const recipient = "0x000000000000000000000000000000000000beef";
  const vec = runRustVectors([
    "vectors",
    "--chain-id", "1",
    "--depth", "10",
    "--salt", init.vault_salt,
    "--vault", deployedVault,
    "--recipient", recipient,
    "--usdc", usdcAddr,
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

  // Check 12: Real ERC-20 MockUSDC transfer (500 USDC) signed with Epoch #2 leaf #1
  const tx12 = await sendTx({ to: deployedVault, data: vec.erc20_exec_calldata });
  if (tx12.reverted) throw new Error(`Check 12 ERC-20 execute failed: ${tx12.errSelector}`);
  const usdcBal1 = decodeUintWord((await staticCallWithGas(usdcAddr, vec.usdc_balance_of_recipient)).returnHex);
  if (usdcBal1 !== 500_000_000n) throw new Error(`Check 12 USDC mismatch: got ${usdcBal1}`);
  gasReport.erc20TransferTotalGas = Number(tx12.totalGas);

  // Check 13: Atomic multi-call executeBatch (0.03 ETH + 250 USDC in ONE PQ signature, leaf #2)
  const tx13 = await sendTx({ to: deployedVault, data: vec.batch_exec_calldata });
  if (tx13.reverted) throw new Error(`Check 13 executeBatch failed: ${tx13.errSelector}`);
  if ((await getBalance(recipient)) !== 1_200_000_000_000_000_000n) {
    throw new Error("Check 13 ETH balance mismatch after batch");
  }
  const usdcBal2 = decodeUintWord((await staticCallWithGas(usdcAddr, vec.usdc_balance_of_recipient)).returnHex);
  if (usdcBal2 !== 750_000_000n) throw new Error(`Check 13 USDC mismatch after batch: got ${usdcBal2}`);
  gasReport.executeBatchTotalGas = Number(tx13.totalGas);

  // Check 14: Canonical ERC-4337 v0.7 validateUserOp + replay rejection + executeFromEntryPoint
  const tx14a = await sendTx({ to: deployedVault, data: vec.validate_user_op_calldata });
  if (tx14a.reverted) throw new Error(`Check 14a validateUserOp reverted: ${tx14a.errSelector}`);
  if (decodeUintWord(tx14a.returnHex) !== 0n) {
    throw new Error(`Check 14a expected validationData=0, got ${tx14a.returnHex}`);
  }
  gasReport.erc4337ValidateUserOpTotalGas = Number(tx14a.totalGas);

  // Replay of same PackedUserOperation MUST return validationData=1 (SIG_VALIDATION_FAILED)
  const tx14b = await sendTx({ to: deployedVault, data: vec.validate_user_op_calldata });
  if (tx14b.reverted || decodeUintWord(tx14b.returnHex) !== 1n) {
    throw new Error(`Check 14b expected replay validationData=1, got ${tx14b.returnHex}`);
  }

  // EntryPoint executes call after validation succeeded
  const tx14c = await sendTx({ to: deployedVault, data: vec.execute_from_ep_calldata });
  if (tx14c.reverted) throw new Error(`Check 14c executeFromEntryPoint failed: ${tx14c.errSelector}`);
  if ((await getBalance(recipient)) !== 1_210_000_000_000_000_000n) {
    throw new Error("Check 14c ETH balance mismatch after executeFromEntryPoint");
  }

  // --- QVaultSafeGuard (Safe{Wallet} v1.3 / v1.4 / v1.5 Transaction & Module Guard) ---
  const depGuard = await sendTx({ data: "0x" + compiled.QVaultSafeGuard.evm.bytecode.object });
  if (depGuard.reverted) throw new Error("QVaultSafeGuard deploy failed");
  const guardAddr = depGuard.createdAddress;

  const depSafe = await sendTx({ data: "0x" + compiled.MockSafe.evm.bytecode.object });
  if (depSafe.reverted) throw new Error("MockSafe deploy failed");
  const safeAddr = depSafe.createdAddress;

  // Fund MockSafe with 5 ETH
  await sendTx({ to: safeAddr, value: 5n * 10n ** 18n });

  const sg = runRustVectors([
    "safe-guard",
    "--chain-id",
    "1",
    "--depth",
    "10",
    "--guard",
    guardAddr,
    "--safe",
    safeAddr,
    "--module",
    relayerAddr.toString(),
    "--recipient",
    recipient,
  ]);

  // Check 15: ERC-165 Safe Guard compliance (ITransactionGuard 0xe6d7a83a, IModuleGuard 0x58401ed8, IERC165 0x01ffc9a7)
  if (decodeUintWord((await staticCallWithGas(guardAddr, sg.supports_tx_guard_calldata)).returnHex) !== 1n) {
    throw new Error("Check 15a: supportsInterface(ITransactionGuard 0xe6d7a83a) must be true");
  }
  if (decodeUintWord((await staticCallWithGas(guardAddr, sg.supports_mod_guard_calldata)).returnHex) !== 1n) {
    throw new Error("Check 15b: supportsInterface(IModuleGuard 0x58401ed8) must be true");
  }
  if (decodeUintWord((await staticCallWithGas(guardAddr, sg.supports_erc165_calldata)).returnHex) !== 1n) {
    throw new Error("Check 15c: supportsInterface(IERC165 0x01ffc9a7) must be true");
  }
  if (decodeUintWord((await staticCallWithGas(guardAddr, sg.supports_invalid_calldata)).returnHex) !== 0n) {
    throw new Error("Check 15d: supportsInterface(0xffffffff) must be false");
  }
  const tx15e = await sendTx({ to: safeAddr, data: sg.setup_guard_calldata });
  if (tx15e.reverted) throw new Error(`Check 15e MockSafe.setupGuard failed: ${tx15e.errSelector}`);

  // Check 16: Quantum Attacker Hijack Suite — WITHOUT PQ signature, attacker CANNOT:
  //   (a) drain Safe ETH, (b) call setGuard(0) to remove guard, or (c) overwrite configureSafe!
  const tx16a = await sendTx({ to: safeAddr, data: sg.mock_exec_tx0_calldata });
  if (!tx16a.reverted || tx16a.errSelector !== sg.error_selectors.MissingPQApproval) {
    throw new Error(`Check 16a expected MissingPQApproval, got ${tx16a.errSelector}`);
  }
  const tx16b = await sendTx({ to: safeAddr, data: sg.mock_exec_uninstall_calldata });
  if (!tx16b.reverted || tx16b.errSelector !== sg.error_selectors.MissingPQApproval) {
    throw new Error(`Check 16b expected MissingPQApproval on setGuard(0), got ${tx16b.errSelector}`);
  }
  const tx16c = await sendTx({ to: safeAddr, data: sg.mock_exec_reconfig_calldata });
  if (!tx16c.reverted || tx16c.errSelector !== sg.error_selectors.MissingPQApproval) {
    throw new Error(`Check 16c expected MissingPQApproval on reconfigure attempt, got ${tx16c.errSelector}`);
  }

  // Check 17: Pure view benchmark + PQ-approved Safe.execTransaction (0.5 ETH transfer)
  const safeView = await staticCallWithGas(guardAddr, sg.verify_safe_action_view_calldata);
  if (safeView.reverted || decodeUintWord("0x" + safeView.returnHex.slice(2, 66)) !== 1n) {
    throw new Error("Check 17a verifySafeActionView failed");
  }
  gasReport.safeGuardVerifyViewGas = Number(safeView.execGas);

  const tx17b = await sendTx({ to: guardAddr, data: sg.approve_tx0_calldata });
  if (tx17b.reverted) throw new Error(`Check 17b approveSafeTx failed: ${tx17b.errSelector}`);
  gasReport.safeGuardApproveTxGas = Number(tx17b.totalGas);

  const balBeforeSafe = await getBalance(recipient);
  const tx17c = await sendTx({ to: safeAddr, data: sg.mock_exec_tx0_calldata });
  if (tx17c.reverted) throw new Error(`Check 17c MockSafe.execTransaction failed: ${tx17c.errSelector}`);
  if ((await getBalance(recipient)) !== balBeforeSafe + 500_000_000_000_000_000n) {
    throw new Error("Check 17c Safe ETH transfer balance mismatch");
  }
  gasReport.safeExecWithGuardOverheadGas = Number(tx17c.totalGas);

  // Check 18: Safe v1.5 Module Guard — unapproved module call reverts; PQ-approved module call succeeds
  const tx18a = await sendTx({ to: safeAddr, data: sg.mock_exec_mod_calldata });
  if (!tx18a.reverted || tx18a.errSelector !== sg.error_selectors.MissingModulePQApproval) {
    throw new Error(`Check 18a expected MissingModulePQApproval, got ${tx18a.errSelector}`);
  }
  const tx18b = await sendTx({ to: guardAddr, data: sg.approve_mod_calldata });
  if (tx18b.reverted) throw new Error(`Check 18b approveModuleTx failed: ${tx18b.errSelector}`);
  const tx18c = await sendTx({ to: safeAddr, data: sg.mock_exec_mod_calldata });
  if (tx18c.reverted) throw new Error(`Check 18c MockSafe.execTransactionFromModule failed: ${tx18c.errSelector}`);
  if ((await getBalance(recipient)) !== balBeforeSafe + 600_000_000_000_000_000n) {
    throw new Error("Check 18c Safe module ETH transfer balance mismatch");
  }

  // Check 19: Safe Emergency Freeze blocks all Safe txs until PQ rotateRoot unfreezes
  const tx19a = await sendTx({ to: guardAddr, data: sg.freeze_calldata });
  if (tx19a.reverted) throw new Error(`Check 19a Safe emergencyFreeze failed: ${tx19a.errSelector}`);
  gasReport.safeGuardFreezeGas = Number(tx19a.totalGas);
  const tx19b = await sendTx({ to: safeAddr, data: sg.mock_exec_tx1_calldata });
  if (!tx19b.reverted || tx19b.errSelector !== sg.error_selectors.SafeIsFrozen) {
    throw new Error(`Check 19b expected SafeIsFrozen, got ${tx19b.errSelector}`);
  }

  // Check 20: Safe PQ rotateRoot unfreezes + rotates to Epoch 1, then nonce 1 Safe tx executes!
  const tx20a = await sendTx({ to: guardAddr, data: sg.rotate_calldata });
  if (tx20a.reverted) throw new Error(`Check 20a Safe rotateRoot failed: ${tx20a.errSelector}`);
  gasReport.safeGuardRotateGas = Number(tx20a.totalGas);

  const tx20b = await sendTx({ to: guardAddr, data: sg.approve_tx1_calldata });
  if (tx20b.reverted) throw new Error(`Check 20b post-rotation approveSafeTx failed: ${tx20b.errSelector}`);
  const tx20c = await sendTx({ to: safeAddr, data: sg.mock_exec_tx1_calldata });
  if (tx20c.reverted) throw new Error(`Check 20c post-rotation Safe.execTransaction failed: ${tx20c.errSelector}`);
  if ((await getBalance(recipient)) !== balBeforeSafe + 800_000_000_000_000_000n) {
    throw new Error("Check 20c post-rotation Safe ETH transfer balance mismatch");
  }

  return {
    hardfork: hardforkName,
    qvaultBytecodeBytes: compiled.QVault.evm.deployedBytecode.object.length / 2,
    safeGuardBytecodeBytes: compiled.QVaultSafeGuard.evm.deployedBytecode.object.length / 2,
    factoryDeployGas: Number(depFactory.totalGas),
    vaultDeployGas: Number(depVault.totalGas),
    safeGuardDeployGas: Number(depGuard.totalGas),
    treeDepth: 10,
    signatureBytes: vec.sig0_bytes,
    rustTreeGenMs: Number(init.tree_gen_ms.toFixed(2)),
    ...gasReport,
  };
}

const cancun = await runSuite("Cancun", Hardfork.Cancun);
const prague = await runSuite("Prague (Pectra / EIP-7623)", Hardfork.Prague);

console.log("\n=== QVAULT + SAFE GUARD REAL SOLIDITY + RUST CROSS-LANGUAGE EVM VERIFICATION: 20/20 PASSED ===");
console.log(JSON.stringify({ cancun, prague }, null, 2));
