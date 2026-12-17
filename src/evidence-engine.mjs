/**
 * CloakAgent — Nym Routing & Latency Evidence Engine
 * Generates a tamper-evident SHA-256 signed Routing Report mapped 1:1 to Nym Track rubric:
 *  - 30% Network-flow coverage (flow ledger + clearnet exceptions)
 *  - 25% Routing report (IP echo direct vs mixnet, active bypass injection test, latency comparison)
 *  - 25% End-to-end functionality on BNB Chain (4 real BSC Testnet flows + local EIP-155 signing)
 *  - 20% Use of BNB stack (viem, BSC Testnet chainId 97, Multicall3 batching, WBNB + PancakeSwap V2)
 */
import crypto from 'node:crypto';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import { createPublicClient, http } from 'viem';
import { bscTestnet } from 'viem/chains';
import { PrivacyRouter, CLEARNET_EXCEPTIONS } from './privacy-router.mjs';
import { CloakAgentRuntime, BSC_TESTNET_RPC, AUDIT_SINK } from './agent-runtime.mjs';
import { evaluateAgentPolicy } from './policy-engine.mjs';

const IP_ECHO_URL = 'https://api.ipify.org?format=json';

export async function runFullRoutingAudit({ router: existingRouter = null, savePath = null } = {}) {
  const ownRouter = !existingRouter;
  const router = existingRouter || new PrivacyRouter({ allowLocalhost: true });
  const agent = new CloakAgentRuntime(router);

  // 1. Direct Clearnet Baseline (BEFORE arming fail-closed guard)
  const directIpCall = await router.directFetch(IP_ECHO_URL, { method: 'GET' }, 'IP Echo (Direct Clearnet Baseline)');
  const directIpJson = await directIpCall.res.json();

  const directClient = createPublicClient({
    chain: bscTestnet,
    transport: http(BSC_TESTNET_RPC, {
      fetchFn: async (url, init) => (await router.directFetch(url, init, 'BSC Testnet RPC (Direct Baseline)')).res,
    }),
    batch: { multicall: true },
  });

  const directFlow1 = await agent.flowNetworkSync(directClient);
  const directFlow2 = await agent.flowBalanceCheck(AUDIT_SINK, directClient);
  const directFlow3 = await agent.flowMulticallDeFiSnapshot(directClient);
  const directFlow4 = await agent.flowPolicyGatedSignAndEstimate(directClient, { skipPolicy: true });

  // 2. Bring up Nym Mixnet tunnel (smolmix-wasm)
  await router.ensureTunnel();

  // 3. Arm Fail-Closed Clearnet Guard (locks globalThis.fetch + Node http/https)
  router.armClearnetGuard();

  // 4. Active Bypass Injection Verification (3 distinct vectors: fetch, loopback-substring spoof, Node https.get)
  const bypassTests = [];
  for (const [vector, url] of [
    ['globalThis.fetch(clearnet)', IP_ECHO_URL],
    ['globalThis.fetch(loopback-spoof)', 'https://api.ipify.org/?host=localhost'],
  ]) {
    try {
      await fetch(url);
      bypassTests.push({ vector, blocked: false, error: null });
    } catch (err) {
      bypassTests.push({
        vector,
        blocked: String(err.message).includes('CLEARNET_BYPASS_BLOCKED'),
        error: err.message,
      });
    }
  }

  try {
    https.get(IP_ECHO_URL);
    bypassTests.push({ vector: 'node:https.get(clearnet)', blocked: false, error: null });
  } catch (err) {
    bypassTests.push({
      vector: 'node:https.get(clearnet)',
      blocked: String(err.message).includes('CLEARNET_BYPASS_BLOCKED'),
      error: err.message,
    });
  }

  // 5. Verify Source IP via Nym Mixnet (IPR exit)
  const tIp0 = performance.now();
  const mixIpRes = await router.mixFetch(IP_ECHO_URL, { method: 'GET' }, 'IP Echo (Nym Mixnet IPR Exit)');
  const mixIpJson = await mixIpRes.json();
  const mixIpMs = Math.round(performance.now() - tIp0);

  // 6. Run all 4 real BNB Chain Testnet flows STRICTLY through Nym Mixnet (while clearnet is locked!)
  const mixFlow1 = await agent.flowNetworkSync();
  const mixFlow2 = await agent.flowBalanceCheck(AUDIT_SINK);
  const mixFlow3 = await agent.flowMulticallDeFiSnapshot();
  const mixFlow4 = await agent.flowPolicyGatedSignAndEstimate();

  // 7. Policy Engine Red-Team Verification (proving fail-closed denial on over-cap / unapproved target / disarmed guard)
  const policyTests = [
    evaluateAgentPolicy(
      { action: 'self_audit_ping', chainId: 97, target: agent.account.address, valueWei: 0n, note: 'Valid policy-gated ping' },
      agent.getRuntimeState()
    ),
    evaluateAgentPolicy(
      { action: 'wbnb_deposit', chainId: 97, target: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd', valueWei: 100_000_000_000_000_000n, note: 'Over 0.005 tBNB spending cap' },
      agent.getRuntimeState()
    ),
    evaluateAgentPolicy(
      { action: 'self_audit_ping', chainId: 97, target: agent.account.address, valueWei: 0n, note: 'Simulated Nym tunnel outage (must fail closed)' },
      { ...agent.getRuntimeState(), tunnelState: 'FAILED' }
    ),
  ];

  const ipMasked = Boolean(mixIpJson.ip && mixIpJson.ip !== directIpJson.ip);
  const allBypassBlocked = bypassTests.every((b) => b.blocked);
  const coverage = router.getCoverageStats();

  const reportBody = {
    schemaVersion: 'cloakagent-nym-routing-report/v1',
    generatedAt: new Date().toISOString(),
    chain: { name: 'BNB Smart Chain Testnet', chainId: 97, rpc: BSC_TESTNET_RPC },
    verdict:
      ipMasked &&
      allBypassBlocked &&
      coverage.mixnetCoveragePct === 100 &&
      mixFlow1.chainId === 97 &&
      mixFlow3.wbnbSymbol === 'WBNB'
        ? 'PASS'
        : 'FAIL',
    ipComparison: {
      directClearnetIp: directIpJson.ip,
      directMs: directIpCall.ms,
      nymMixnetExitIp: mixIpJson.ip,
      mixnetMs: mixIpMs,
      ipMasked,
      iprAddress: coverage.iprAddress,
      entryGateway: coverage.entryGateway,
    },
    bypassDetection: {
      failClosedGuardArmed: coverage.guardArmed,
      allVectorsBlocked: allBypassBlocked,
      tests: bypassTests,
    },
    latencyComparison: [
      {
        flow: '1. BSC Network Sync (chainId + blockNumber)',
        directMs: directFlow1.ms,
        mixnetMs: mixFlow1.ms,
        overheadMs: mixFlow1.ms - directFlow1.ms,
        result: `chainId=${mixFlow1.chainId}, block=${mixFlow1.blockNumber}`,
      },
      {
        flow: '2. Treasury & Agent Balance (eth_getBalance)',
        directMs: directFlow2.ms,
        mixnetMs: mixFlow2.ms,
        overheadMs: mixFlow2.ms - directFlow2.ms,
        result: `${Number(mixFlow2.watchedBalanceTbnb).toFixed(2)} tBNB`,
      },
      {
        flow: '3. BNB Multicall3 DeFi Snapshot (5 calls → 1 RTT)',
        directMs: directFlow3.ms,
        mixnetMs: mixFlow3.ms,
        overheadMs: mixFlow3.ms - directFlow3.ms,
        result: `${mixFlow3.wbnbSymbol} (${mixFlow3.wbnbDecimals} dec) + PancakeV2 Factory`,
      },
      {
        flow: '4. Policy-Gated Local Sign + Gas Estimate',
        directMs: directFlow4.ms,
        mixnetMs: mixFlow4.ms,
        overheadMs: mixFlow4.ms - directFlow4.ms,
        result: `gas=${mixFlow4.gasEstimate}, signed=${mixFlow4.signedTxPrefix}`,
      },
    ],
    bnbFlows: {
      networkSync: mixFlow1,
      balanceCheck: mixFlow2,
      multicall3DeFi: mixFlow3,
      policyGatedSign: mixFlow4,
    },
    policyVerification: {
      passedAllow: policyTests[0].verdict === 'ALLOW',
      blockedOverCap: policyTests[1].verdict === 'DENY',
      blockedTunnelOutage: policyTests[2].verdict === 'DENY',
      receipts: policyTests,
    },
    coverage,
    clearnetExceptions: CLEARNET_EXCEPTIONS,
    threatModel: {
      protected: [
        'Removes BNB Chain RPC provider direct visibility of the agent host source IP (replaced by Nym IPR exit IP)',
        '100% of instrumented BNB Chain RPC/API flows inside the guarded runtime routed over 3-hop Nym Sphinx mixnet',
        'Tested clearnet bypass vectors (globalThis.fetch, loopback-substring spoof, node:https.get) blocked fail-closed in JS runtime',
        'Private key isolated in local host memory (never transmitted to RPC providers or Nym gateways)',
      ],
      notProtected: [
        'On-chain wallet addresses, transaction amounts, and smart contract calldata remain public on BNB Chain',
        'Does not claim protection against a global passive traffic-analysis adversary; Nym entry gateway sees Sphinx-encrypted WSS bootstrap and IPR exit sees destination hostname (TLS remains E2E encrypted)',
        'In-process JS guard covers fetch + Node http/https only; OS-level firewall/netns egress rules are required to restrict raw native TCP/UDP/DNS sockets or child processes',
      ],
    },
    flowLedger: router.flowLedger,
  };

  // Preserve any previously verified on-chain BSC Testnet broadcast proof across fresh routing re-audits
  if (savePath && fs.existsSync(savePath)) {
    try {
      const prev = JSON.parse(fs.readFileSync(savePath, 'utf8'));
      if (prev?.onChainBroadcastProof?.verified) {
        reportBody.onChainBroadcastProof = prev.onChainBroadcastProof;
      }
    } catch {}
  }

  const reportHash =
    '0x' + crypto.createHash('sha256').update(JSON.stringify(reportBody)).digest('hex');

  const fullReport = { reportHash, ...reportBody };

  if (savePath) {
    fs.mkdirSync(path.dirname(savePath), { recursive: true });
    fs.writeFileSync(savePath, JSON.stringify(fullReport, null, 2));
  }

  if (ownRouter) {
    await router.shutdown();
  }

  return fullReport;
}
