import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import solc from "solc";

const ROOT = path.resolve(import.meta.dirname, "..");
const CONTRACTS_DIR = path.join(ROOT, "contracts");
const OUT_PATH = path.join(CONTRACTS_DIR, "artifacts.json");

const sources = {};
for (const file of ["WOTSPlus128.sol", "QVault.sol", "QVaultFactory.sol", "QVaultSafeGuard.sol"]) {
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

if (errors.length > 0 || warnings.length > 0) {
  for (const e of [...errors, ...warnings]) console.error(e.formattedMessage);
  process.exit(1);
}

const qvault = output.contracts["QVault.sol"]["QVault"];
const factory = output.contracts["QVaultFactory.sol"]["QVaultFactory"];
const safeGuard = output.contracts["QVaultSafeGuard.sol"]["QVaultSafeGuard"];

const qvaultBytecode = "0x" + qvault.evm.bytecode.object;
const factoryBytecode = "0x" + factory.evm.bytecode.object;
const safeGuardBytecode = "0x" + safeGuard.evm.bytecode.object;

const artifacts = {
  compiler: "solc-0.8.28",
  evmVersion: "cancun",
  optimizerRuns: 200,
  QVault: {
    bytecode: qvaultBytecode,
    bytecodeSha256: crypto.createHash("sha256").update(qvaultBytecode).digest("hex"),
    deployedBytecodeBytes: qvault.evm.deployedBytecode.object.length / 2,
    abi: qvault.abi,
  },
  QVaultFactory: {
    bytecode: factoryBytecode,
    bytecodeSha256: crypto.createHash("sha256").update(factoryBytecode).digest("hex"),
    deployedBytecodeBytes: factory.evm.deployedBytecode.object.length / 2,
    abi: factory.abi,
  },
  QVaultSafeGuard: {
    bytecode: safeGuardBytecode,
    bytecodeSha256: crypto.createHash("sha256").update(safeGuardBytecode).digest("hex"),
    deployedBytecodeBytes: safeGuard.evm.deployedBytecode.object.length / 2,
    abi: safeGuard.abi,
  },
};

fs.writeFileSync(OUT_PATH, JSON.stringify(artifacts, null, 2) + "\n");
console.log(
  `Wrote ${OUT_PATH} (QVault=${artifacts.QVault.deployedBytecodeBytes}B, QVaultFactory=${artifacts.QVaultFactory.deployedBytecodeBytes}B, QVaultSafeGuard=${artifacts.QVaultSafeGuard.deployedBytecodeBytes}B)`
);
