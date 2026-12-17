/**
 * CloakAgent — BNB Chain Agent Execution Runtime (viem + Multicall3 + Local Signer)
 * Every BNB Smart Chain RPC request is strictly routed through PrivacyRouter.mixFetch.
 * Private keys stay strictly in local host memory — never shared with RPC or Nym gateways.
 */
import {
  createPublicClient,
  http,
  formatEther,
  parseAbi,
  encodeFunctionData,
  parseGwei,
} from 'viem';
import { privateKeyToAccount, generatePrivateKey } from 'viem/accounts';
import { bscTestnet } from 'viem/chains';
import { evaluateAgentPolicy } from './policy-engine.mjs';

export const BSC_TESTNET_RPC = process.env.BSC_TESTNET_RPC || 'https://bsc-testnet-rpc.publicnode.com';
export const WBNB_TESTNET = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';
export const MULTICALL3_BSC = '0xcA11bde05977b3631167028862bE2a173976CA11';
export const PANCAKE_ROUTER_TESTNET = '0xD99D1c33F9fC3444f8101754aBC46c52416550D1';
export const AUDIT_SINK = '0x000000000000000000000000000000000000dEaD';

const ERC20_ABI = parseAbi([
  'function symbol() view returns (string)',
  'function decimals() view returns (uint8)',
  'function totalSupply() view returns (uint256)',
]);

const PANCAKE_ROUTER_ABI = parseAbi([
  'function WETH() view returns (address)',
  'function factory() view returns (address)',
]);

export class CloakAgentRuntime {
  constructor(router, { privateKey } = {}) {
    this.router = router;
    const key = privateKey || process.env.CLOAKAGENT_PRIVATE_KEY || generatePrivateKey();
    this.account = privateKeyToAccount(key);
    this.ephemeralKey = !privateKey && !process.env.CLOAKAGENT_PRIVATE_KEY;

    this.mixClient = createPublicClient({
      chain: bscTestnet,
      transport: http(BSC_TESTNET_RPC, {
        fetchFn: this.router.getViemFetchFn('BNB Chain Testnet JSON-RPC (Nym Mixnet)'),
        timeout: 45_000,
      }),
      batch: { multicall: true },
    });
  }

  getRuntimeState() {
    return {
      tunnelState: this.router.tunnelState,
      guardArmed: this.router.guardArmed,
      iprAddress: this.router.iprAddress,
      agentAddress: this.account.address,
      ephemeralKey: this.ephemeralKey,
      chainId: bscTestnet.id,
      rpcEndpoint: BSC_TESTNET_RPC,
    };
  }

  /**
   * Flow 1: Network Sync (eth_chainId + eth_blockNumber) over Nym Mixnet
   */
  async flowNetworkSync(client = this.mixClient) {
    const t0 = performance.now();
    const [chainId, blockNumber] = await Promise.all([
      client.getChainId(),
      client.getBlockNumber(),
    ]);
    return {
      flow: 'network_sync',
      label: 'BSC Testnet Sync (eth_chainId + eth_blockNumber)',
      chainId,
      blockNumber: blockNumber.toString(),
      ms: Math.round(performance.now() - t0),
    };
  }

  /**
   * Flow 2: Treasury Balance Check (eth_getBalance) over Nym Mixnet
   */
  async flowBalanceCheck(address = AUDIT_SINK, client = this.mixClient) {
    const t0 = performance.now();
    const [targetBal, agentBal] = await Promise.all([
      client.getBalance({ address }),
      client.getBalance({ address: this.account.address }),
    ]);
    return {
      flow: 'balance_check',
      label: 'Wallet & Treasury Balance (eth_getBalance)',
      watchedAddress: address,
      watchedBalanceTbnb: formatEther(targetBal),
      agentAddress: this.account.address,
      agentBalanceTbnb: formatEther(agentBal),
      ms: Math.round(performance.now() - t0),
    };
  }

  /**
   * Flow 3: BNB Stack Multicall3 Batched DeFi Read (5 reads packed into 1 Nym Mixnet RTT!)
   */
  async flowMulticallDeFiSnapshot(client = this.mixClient) {
    const t0 = performance.now();
    const results = await client.multicall({
      multicallAddress: MULTICALL3_BSC,
      contracts: [
        { address: WBNB_TESTNET, abi: ERC20_ABI, functionName: 'symbol' },
        { address: WBNB_TESTNET, abi: ERC20_ABI, functionName: 'decimals' },
        { address: WBNB_TESTNET, abi: ERC20_ABI, functionName: 'totalSupply' },
        { address: PANCAKE_ROUTER_TESTNET, abi: PANCAKE_ROUTER_ABI, functionName: 'WETH' },
        { address: PANCAKE_ROUTER_TESTNET, abi: PANCAKE_ROUTER_ABI, functionName: 'factory' },
      ],
    });
    return {
      flow: 'multicall3_defi_snapshot',
      label: 'BNB Multicall3 Batched DeFi Read (5 calls → 1 Mixnet RTT)',
      multicallAddress: MULTICALL3_BSC,
      callsBatched: 5,
      wbnbSymbol: results[0].result,
      wbnbDecimals: results[1].result,
      wbnbTotalSupply: results[2].result?.toString(),
      pancakeWeth: results[3].result,
      pancakeFactory: results[4].result,
      ms: Math.round(performance.now() - t0),
    };
  }

  /**
   * Flow 4: Policy-Gated Agent Execution — Local EIP-155 Signing + Gas Estimation over Nym Mixnet
   * Private key NEVER leaves local host; only signed raw tx / RPC simulation crosses mixnet.
   */
  async flowPolicyGatedSignAndEstimate(client = this.mixClient, { skipPolicy = false } = {}) {
    const t0 = performance.now();
    const intent = {
      action: 'self_audit_ping',
      chainId: bscTestnet.id,
      target: this.account.address,
      valueWei: 0n,
      note: 'Zero-value self-audit signed transaction verifying local signer + mixnet gas estimation',
    };

    const policyReceipt = skipPolicy
      ? { verdict: 'SKIPPED_BASELINE' }
      : evaluateAgentPolicy(intent, this.getRuntimeState());

    if (!skipPolicy && policyReceipt.verdict !== 'ALLOW') {
      throw new Error(`POLICY_DENIED: ${policyReceipt.failedRules.join(', ')}`);
    }

    const [nonce, gasEstimate, gasPrice] = await Promise.all([
      client.getTransactionCount({ address: this.account.address }),
      client.estimateGas({
        account: this.account.address,
        to: this.account.address,
        value: 0n,
        data: '0x436c6f616b4167656e74', // "CloakAgent" hex tag
      }),
      client.getGasPrice(),
    ]);

    // Sign locally inside host memory (private key never touches network or Nym IPR)
    const signedTx = await this.account.signTransaction({
      chainId: bscTestnet.id,
      nonce,
      to: this.account.address,
      value: 0n,
      data: '0x436c6f616b4167656e74',
      gas: gasEstimate,
      gasPrice: gasPrice > 0n ? gasPrice : parseGwei('3'),
      type: 'legacy',
    });

    return {
      flow: 'policy_gated_sign_and_estimate',
      label: 'Policy-Gated Local Signing + Gas Estimation (EIP-155)',
      policyVerdict: policyReceipt.verdict,
      policyReceiptHash: policyReceipt.receiptHash || null,
      signerAddress: this.account.address,
      nonce,
      gasEstimate: gasEstimate.toString(),
      gasPriceWei: gasPrice.toString(),
      signedTxPrefix: signedTx.slice(0, 34) + '…',
      signedTxBytes: (signedTx.length - 2) / 2,
      privateKeyExposedToNetwork: false,
      ms: Math.round(performance.now() - t0),
    };
  }
}
