#!/usr/bin/env node
/**
 * CloakAgent — P0 Technical Spike (Nym Mixnet v3 + BNB Smart Chain Testnet RPC)
 * Verifies:
 *  1. Source IP comparison (Direct Clearnet vs Nym Mixnet IPR exit)
 *  2. 3 real BSC Testnet (chainId 97) RPC flows via mixFetch + viem custom fetchFn
 *  3. Latency comparison (direct vs mixnet)
 *  4. Fail-closed clearnet bypass detection & prevention guard
 */
import { setupMixTunnel, mixFetch, disconnectMixTunnel } from '@nymproject/mix-fetch';
import { createPublicClient, http, formatEther, parseAbi } from 'viem';
import { bscTestnet } from 'viem/chains';

const BSC_TESTNET_RPC = 'https://bsc-testnet-rpc.publicnode.com';
const IP_ECHO_URL = 'https://api.ipify.org?format=json';
const WBNB_TESTNET = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';
const SAMPLE_ADDR = '0x000000000000000000000000000000000000dEaD';

const ERC20_ABI = parseAbi([
  'function symbol() view returns (string)',
  'function decimals() view returns (uint8)',
  'function totalSupply() view returns (uint256)',
]);

async function timed(fn) {
  const t0 = performance.now();
  const value = await fn();
  return { value, ms: Math.round(performance.now() - t0) };
}

async function main() {
  console.log('=== CloakAgent P0 Technical Spike: Nym Mixnet v3 + BSC Testnet ===\n');

  // 1. Direct clearnet baseline
  const directIp = await timed(async () => {
    const res = await fetch(IP_ECHO_URL);
    return (await res.json()).ip;
  });
  console.log(`[DIRECT] Source IP: ${directIp.value} (${directIp.ms} ms)`);

  const directClient = createPublicClient({
    chain: bscTestnet,
    transport: http(BSC_TESTNET_RPC),
  });

  const dFlow1 = await timed(async () => ({
    chainId: await directClient.getChainId(),
    blockNumber: (await directClient.getBlockNumber()).toString(),
  }));
  const dFlow2 = await timed(async () => formatEther(await directClient.getBalance({ address: SAMPLE_ADDR })));
  const dFlow3 = await timed(async () => ({
    symbol: await directClient.readContract({ address: WBNB_TESTNET, abi: ERC20_ABI, functionName: 'symbol' }),
    totalSupply: (await directClient.readContract({ address: WBNB_TESTNET, abi: ERC20_ABI, functionName: 'totalSupply' })).toString(),
  }));
  console.log(`[DIRECT] Flow 1 (chainId + blockNumber): ${JSON.stringify(dFlow1.value)} (${dFlow1.ms} ms)`);
  console.log(`[DIRECT] Flow 2 (eth_getBalance):        ${dFlow2.value} tBNB (${dFlow2.ms} ms)`);
  console.log(`[DIRECT] Flow 3 (eth_call WBNB):         ${JSON.stringify(dFlow3.value)} (${dFlow3.ms} ms)\n`);

  // 2. Bring up Nym Mixnet tunnel
  console.log('[NYM] Bringing up Nym mixnet tunnel (smolmix-wasm)...');
  const tunnelUp = await timed(async () => {
    await setupMixTunnel();
  });
  console.log(`[NYM] Tunnel READY in ${tunnelUp.ms} ms!\n`);

  // 3. Verify exit IP through Nym Mixnet
  const mixIp = await timed(async () => {
    const res = await mixFetch(IP_ECHO_URL);
    return (await res.json()).ip;
  });
  const ipMasked = mixIp.value && mixIp.value !== directIp.value;
  console.log(`[NYM] Exit IP:   ${mixIp.value} (${mixIp.ms} ms) | Masked: ${ipMasked ? 'YES (PASS)' : 'NO (FAIL)'}`);

  // 4. Enable Fail-Closed Clearnet Guard on globalThis.fetch
  const origFetch = globalThis.fetch;
  const blockedClearnetAttempts = [];
  globalThis.fetch = async (input, init) => {
    const target = typeof input === 'string' ? input : input?.url || String(input);
    blockedClearnetAttempts.push(target);
    throw new Error(`CLEARNET_BYPASS_BLOCKED: Direct fetch to ${target} denied by CloakAgent fail-closed guard`);
  };

  let bypassGuardPassed = false;
  try {
    await fetch(IP_ECHO_URL);
  } catch (err) {
    bypassGuardPassed = String(err.message).includes('CLEARNET_BYPASS_BLOCKED');
    console.log(`[GUARD] Accidental clearnet fetch blocked: ${bypassGuardPassed ? 'YES (PASS)' : 'NO (FAIL)'} -> ${err.message}\n`);
  }

  // 5. Run all 3 BSC Testnet flows through Nym Mixnet via viem custom fetchFn (while globalThis.fetch is LOCKED!)
  const mixClient = createPublicClient({
    chain: bscTestnet,
    transport: http(BSC_TESTNET_RPC, {
      fetchFn: (url, init) => mixFetch(url, init),
      timeout: 30_000,
    }),
  });

  const mFlow1 = await timed(async () => ({
    chainId: await mixClient.getChainId(),
    blockNumber: (await mixClient.getBlockNumber()).toString(),
  }));
  const mFlow2 = await timed(async () => formatEther(await mixClient.getBalance({ address: SAMPLE_ADDR })));
  const mFlow3 = await timed(async () => ({
    symbol: await mixClient.readContract({ address: WBNB_TESTNET, abi: ERC20_ABI, functionName: 'symbol' }),
    totalSupply: (await mixClient.readContract({ address: WBNB_TESTNET, abi: ERC20_ABI, functionName: 'totalSupply' })).toString(),
  }));

  globalThis.fetch = origFetch;

  console.log(`[NYM] Flow 1 (chainId + blockNumber): ${JSON.stringify(mFlow1.value)} (${mFlow1.ms} ms)`);
  console.log(`[NYM] Flow 2 (eth_getBalance):        ${mFlow2.value} tBNB (${mFlow2.ms} ms)`);
  console.log(`[NYM] Flow 3 (eth_call WBNB):         ${JSON.stringify(mFlow3.value)} (${mFlow3.ms} ms)\n`);

  const summary = {
    verdict: ipMasked && bypassGuardPassed && mFlow1.value.chainId === 97 && mFlow3.value.symbol === 'WBNB' ? 'GO' : 'NO_GO',
    tunnelBringUpMs: tunnelUp.ms,
    ipComparison: { direct: directIp.value, mixnet: mixIp.value, masked: ipMasked, directMs: directIp.ms, mixnetMs: mixIp.ms },
    bypassGuard: { failClosedBlocked: bypassGuardPassed, interceptedCount: blockedClearnetAttempts.length },
    flows: {
      chainAndBlock: { directMs: dFlow1.ms, mixnetMs: mFlow1.ms, chainId: mFlow1.value.chainId, blockNumber: mFlow1.value.blockNumber },
      getBalance: { directMs: dFlow2.ms, mixnetMs: mFlow2.ms, balanceTbnb: mFlow2.value },
      ethCallWbnb: { directMs: dFlow3.ms, mixnetMs: mFlow3.ms, symbol: mFlow3.value.symbol },
    },
  };

  console.log('=== P0 SPIKE SUMMARY ===');
  console.log(JSON.stringify(summary, null, 2));

  await disconnectMixTunnel();
  process.exit(summary.verdict === 'GO' ? 0 : 1);
}

main().catch(async (err) => {
  console.error('[P0 FATAL]', err);
  try { await disconnectMixTunnel(); } catch {}
  process.exit(1);
});
