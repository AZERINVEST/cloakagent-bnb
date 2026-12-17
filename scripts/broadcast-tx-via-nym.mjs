#!/usr/bin/env node
/**
 * CloakAgent — Real On-Chain BNB Smart Chain Testnet Broadcast STRICTLY over Nym Mixnet v3
 * 1. Brings up smolmix-wasm Nym Mixnet tunnel & arms fail-closed Clearnet Guard
 * 2. Evaluates deterministic Policy Engine (ALLOW/DENY + SHA-256 receipt)
 * 3. Signs a real EIP-155 self-audit transaction locally (private key never leaves host)
 * 4. Broadcasts eth_sendRawTransaction + polls eth_getTransactionReceipt STRICTLY via mixFetch
 * 5. Embeds verifiable BscScan Testnet tx hash into proofs/routing-report-latest.json
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { formatEther, parseGwei } from 'viem';
import { bscTestnet } from 'viem/chains';
import { PrivacyRouter } from '../src/privacy-router.mjs';
import { CloakAgentRuntime } from '../src/agent-runtime.mjs';
import { evaluateAgentPolicy } from '../src/policy-engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_PATH = path.join(__dirname, '..', 'proofs', 'routing-report-latest.json');

// Load local .env without printing secrets
const envPath = path.join(__dirname, '..', '.env');
if (fs.existsSync(envPath)) {
  for (const line of fs.readFileSync(envPath, 'utf8').split('\n')) {
    const m = line.match(/^([A-Z0-9_]+)=(.+)$/);
    if (m && !process.env[m[1]]) process.env[m[1]] = m[2].trim();
  }
}

async function main() {
  if (!process.env.CLOAKAGENT_PRIVATE_KEY) {
    throw new Error('Missing CLOAKAGENT_PRIVATE_KEY in .env');
  }

  const router = new PrivacyRouter({ allowLocalhost: true });
  const agent = new CloakAgentRuntime(router);

  console.log(`[CloakAgent] Burner Address: ${agent.account.address}`);
  console.log('[CloakAgent] Bringing up Nym Mixnet tunnel (smolmix-wasm)...');
  await router.ensureTunnel();
  router.armClearnetGuard();

  // Verify exit IP over Nym Mixnet
  const ipRes = await router.mixFetch('https://api.ipify.org?format=json', { method: 'GET' }, 'Broadcast Session IP Echo (Nym Mixnet)');
  const { ip: exitIp } = await ipRes.json();
  console.log(`[CloakAgent] Nym Exit IP: ${exitIp} (Clearnet Guard ARMED)`);

  // Check funded balance strictly through Nym Mixnet
  const balance = await agent.mixClient.getBalance({ address: agent.account.address });
  console.log(`[CloakAgent] BSC Testnet Balance via Nym: ${formatEther(balance)} tBNB`);
  if (balance < 100_000_000_000_000n) {
    await router.shutdown();
    throw new Error(`Insufficient tBNB balance (${formatEther(balance)} tBNB). Send >= 0.005 tBNB to ${agent.account.address} first.`);
  }

  // Evaluate deterministic policy BEFORE signing
  const intent = {
    action: 'self_audit_ping',
    chainId: bscTestnet.id,
    target: agent.account.address,
    valueWei: 0n,
    note: 'Live on-chain BNB Smart Chain Testnet broadcast routed 100% through Nym Mixnet v3',
  };
  const policyReceipt = evaluateAgentPolicy(intent, agent.getRuntimeState());
  if (policyReceipt.verdict !== 'ALLOW') {
    await router.shutdown();
    throw new Error(`POLICY_DENIED: ${policyReceipt.failedRules.join(', ')}`);
  }

  // Fetch nonce, gas & gasPrice strictly over Nym Mixnet
  const dataHex = '0x436c6f616b4167656e745f4e796d5f424e425f50726f6f66'; // "CloakAgent_Nym_BNB_Proof"
  const [nonce, gasEstimate, gasPrice] = await Promise.all([
    agent.mixClient.getTransactionCount({ address: agent.account.address }),
    agent.mixClient.estimateGas({ account: agent.account.address, to: agent.account.address, value: 0n, data: dataHex }),
    agent.mixClient.getGasPrice(),
  ]);

  const effectiveGasPrice = gasPrice > parseGwei('1') ? gasPrice : parseGwei('3');
  const signedTx = await agent.account.signTransaction({
    chainId: bscTestnet.id,
    nonce,
    to: agent.account.address,
    value: 0n,
    data: dataHex,
    gas: gasEstimate,
    gasPrice: effectiveGasPrice,
    type: 'legacy',
  });

  console.log('[CloakAgent] Broadcasting signed raw tx via eth_sendRawTransaction over Nym Mixnet...');
  const t0 = performance.now();
  const txHash = await agent.mixClient.sendRawTransaction({ serializedTransaction: signedTx });
  const broadcastMs = Math.round(performance.now() - t0);
  console.log(`[CloakAgent] Broadcasted txHash: ${txHash} (${broadcastMs} ms via Nym Mixnet)`);

  console.log('[CloakAgent] Waiting for BSC Testnet confirmation via Nym Mixnet...');
  const receipt = await agent.mixClient.waitForTransactionReceipt({ hash: txHash, timeout: 60_000 });
  const totalMs = Math.round(performance.now() - t0);

  const onChainProof = {
    verified: receipt.status === 'success',
    chain: 'BNB Smart Chain Testnet (chainId 97)',
    txHash,
    explorerUrl: `https://testnet.bscscan.com/tx/${txHash}`,
    blockNumber: receipt.blockNumber.toString(),
    from: agent.account.address,
    to: agent.account.address,
    gasUsed: receipt.gasUsed.toString(),
    broadcastMs,
    confirmTotalMs: totalMs,
    nymExitIp: exitIp,
    nymIprAddress: router.iprAddress,
    clearnetGuardArmed: router.guardArmed,
    policyReceiptHash: policyReceipt.receiptHash,
    timestamp: new Date().toISOString(),
  };

  // Embed into routing-report-latest.json and recompute SHA-256 reportHash
  if (fs.existsSync(REPORT_PATH)) {
    const existing = JSON.parse(fs.readFileSync(REPORT_PATH, 'utf8'));
    delete existing.reportHash;
    existing.onChainBroadcastProof = onChainProof;
    const newHash = '0x' + crypto.createHash('sha256').update(JSON.stringify(existing)).digest('hex');
    fs.writeFileSync(REPORT_PATH, JSON.stringify({ reportHash: newHash, ...existing }, null, 2));
    console.log(`[CloakAgent] Updated routing-report-latest.json with new SHA-256: ${newHash}`);
  }

  console.log('\n=== REAL ON-CHAIN BSC TESTNET TX OVER NYM MIXNET ===');
  console.log(JSON.stringify(onChainProof, null, 2));

  await router.shutdown();
  process.exit(0);
}

main().catch((err) => {
  console.error('[BROADCAST ERROR]', err.message || err);
  process.exit(1);
});
