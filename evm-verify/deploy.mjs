import fs from "node:fs";
import path from "node:path";
import { createFeeMarket1559Tx } from "@ethereumjs/tx";
import { createCustomCommon, Mainnet, Hardfork } from "@ethereumjs/common";
import { createAddressFromPrivateKey, hexToBytes, bytesToHex } from "@ethereumjs/util";

function arg(name) {
  const idx = process.argv.indexOf(name);
  return idx >= 0 ? process.argv[idx + 1] : null;
}

const rpcUrl = arg("--rpc") || process.env.QVAULT_RPC_URL;
const privHex = arg("--private-key") || process.env.QVAULT_DEPLOYER_KEY;
const only = (arg("--only") || "all").toLowerCase(); // factory | guard | all

if (!rpcUrl || !privHex) {
  console.error(
    "Usage: node deploy.mjs --rpc <RPC_URL> --private-key <0x32B_HEX> [--only all|factory|guard]\n" +
      "Examples:\n" +
      "  Arbitrum Sepolia: node deploy.mjs --rpc https://sepolia-rollup.arbitrum.io/rpc --private-key 0x...\n" +
      "  Base Sepolia:     node deploy.mjs --rpc https://sepolia.base.org --private-key 0x..."
  );
  process.exit(1);
}

const EXPLORERS = {
  1n: "https://etherscan.io",
  11155111n: "https://sepolia.etherscan.io",
  42161n: "https://arbiscan.io",
  421614n: "https://sepolia.arbiscan.io",
  8453n: "https://basescan.org",
  84532n: "https://sepolia.basescan.org",
  10n: "https://optimistic.etherscan.io",
};

async function rpc(method, params = []) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const json = await res.json();
  if (json.error) throw new Error(`${method}: ${json.error.message}`);
  return json.result;
}

const artifacts = JSON.parse(
  fs.readFileSync(path.resolve(import.meta.dirname, "..", "contracts", "artifacts.json"), "utf8")
);

const privBytes = hexToBytes(privHex.startsWith("0x") ? privHex : "0x" + privHex);
const deployer = createAddressFromPrivateKey(privBytes).toString();

const chainId = BigInt(await rpc("eth_chainId"));
let nonce = BigInt(await rpc("eth_getTransactionCount", [deployer, "pending"]));
const balance = BigInt(await rpc("eth_getBalance", [deployer, "latest"]));
const explorer = EXPLORERS[chainId] || "";

console.log(`Deployer: ${deployer} | chainId: ${chainId} | balance: ${(Number(balance) / 1e18).toFixed(6)} ETH`);

async function deployContract(name, bytecode) {
  const gasPrice = BigInt(await rpc("eth_gasPrice"));
  const estGas = BigInt(await rpc("eth_estimateGas", [{ from: deployer, data: bytecode }]));
  const maxFeePerGas = (gasPrice * 13n) / 10n + 1_000_000n;
  const maxPriorityFeePerGas = 1_000_000n;

  const common = createCustomCommon({ chainId }, Mainnet, { hardfork: Hardfork.Cancun });
  const tx = createFeeMarket1559Tx(
    {
      chainId,
      nonce,
      maxPriorityFeePerGas,
      maxFeePerGas,
      gasLimit: (estGas * 12n) / 10n,
      data: hexToBytes(bytecode),
    },
    { common }
  ).sign(privBytes);
  nonce += 1n;

  const txHash = await rpc("eth_sendRawTransaction", [bytesToHex(tx.serialize())]);
  console.log(`Broadcast ${name} deploy tx: ${explorer ? `${explorer}/tx/${txHash}` : txHash}`);

  for (let i = 0; i < 60; i++) {
    await new Promise((r) => setTimeout(r, 2000));
    const receipt = await rpc("eth_getTransactionReceipt", [txHash]);
    if (receipt) {
      if (receipt.status !== "0x1") throw new Error(`${name} deployment reverted on-chain`);
      const addr = receipt.contractAddress;
      console.log(
        `${name} deployed at: ${addr} (gasUsed=${BigInt(receipt.gasUsed)})${
          explorer ? ` -> ${explorer}/address/${addr}` : ""
        }`
      );
      return addr;
    }
  }
  throw new Error(`Timed out waiting for ${name} deployment receipt`);
}

if (only === "all" || only === "factory") {
  await deployContract("QVaultFactory", artifacts.QVaultFactory.bytecode);
}
if (only === "all" || only === "guard") {
  await deployContract("QVaultSafeGuard", artifacts.QVaultSafeGuard.bytecode);
}
