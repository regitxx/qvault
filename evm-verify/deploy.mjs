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

if (!rpcUrl || !privHex) {
  console.error(
    "Usage: node deploy.mjs --rpc <RPC_URL> --private-key <0x32B_HEX>\n" +
      "Example (Base Sepolia): node deploy.mjs --rpc https://sepolia.base.org --private-key 0x..."
  );
  process.exit(1);
}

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
const nonce = BigInt(await rpc("eth_getTransactionCount", [deployer, "pending"]));
const gasPrice = BigInt(await rpc("eth_gasPrice"));
const balance = BigInt(await rpc("eth_getBalance", [deployer, "latest"]));

console.log(`Deployer: ${deployer} | chainId: ${chainId} | balance: ${(Number(balance) / 1e18).toFixed(6)} ETH`);

const data = artifacts.QVaultFactory.bytecode;
const estGas = BigInt(await rpc("eth_estimateGas", [{ from: deployer, data }]));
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
    data: hexToBytes(data),
  },
  { common }
).sign(privBytes);

const rawHex = bytesToHex(tx.serialize());
const txHash = await rpc("eth_sendRawTransaction", [rawHex]);
console.log(`Broadcast QVaultFactory deploy tx: ${txHash}`);

for (let i = 0; i < 60; i++) {
  await new Promise((r) => setTimeout(r, 2000));
  const receipt = await rpc("eth_getTransactionReceipt", [txHash]);
  if (receipt) {
    if (receipt.status !== "0x1") throw new Error("Deployment reverted on-chain");
    console.log(`QVaultFactory deployed at: ${receipt.contractAddress} (gasUsed=${BigInt(receipt.gasUsed)})`);
    process.exit(0);
  }
}
throw new Error("Timed out waiting for deployment receipt");
