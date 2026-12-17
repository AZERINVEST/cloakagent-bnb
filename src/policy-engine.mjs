/**
 * CloakAgent — Deterministic Fail-Closed Agent Policy Engine
 * Enforces privacy + spending + target constraints BEFORE any BNB Chain signing or RPC broadcast.
 */
import crypto from 'node:crypto';
import { formatEther } from 'viem';

export const DEFAULT_POLICY = {
  policyId: 'cloakagent-bsc-testnet-v1',
  allowedChainIds: [97], // BNB Smart Chain Testnet
  requireMixnetReady: true,
  requireClearnetGuardArmed: true,
  maxValueWei: 5_000_000_000_000_000n, // 0.005 tBNB max per autonomous agent tx
  allowedContracts: {
    '0xae13d989dac2f0debff460ac112a837c89baa7cd': 'WBNB (BSC Testnet)',
    '0xca11bde05977b3631167028862be2a173976ca11': 'Multicall3 (BSC Testnet)',
    '0xd99d1c33f9fc3444f8101754abc46c52416550d1': 'PancakeSwap V2 Router (BSC Testnet)',
    '0x000000000000000000000000000000000000dead': 'Burn / Audit Sink',
  },
  allowedActions: ['read_multicall', 'check_balance', 'estimate_gas', 'self_audit_ping', 'wbnb_deposit'],
};

export function evaluateAgentPolicy(intent, runtimeState, policy = DEFAULT_POLICY) {
  const checks = [];
  const addCheck = (name, passed, detail) => checks.push({ name, passed, detail });

  // 1. Mixnet tunnel MUST be READY (zero silent fallback to clearnet)
  const mixnetOk = !policy.requireMixnetReady || runtimeState.tunnelState === 'READY';
  addCheck(
    'nym_mixnet_ready',
    mixnetOk,
    mixnetOk
      ? `Nym Mixnet tunnel is READY (IPR=${runtimeState.iprAddress ? runtimeState.iprAddress.slice(0, 18) + '…' : 'active'})`
      : `DENIED: Nym tunnel state is ${runtimeState.tunnelState}; fail-closed policy forbids clearnet fallback`
  );

  // 2. Fail-closed Clearnet Guard MUST be armed
  const guardOk = !policy.requireClearnetGuardArmed || Boolean(runtimeState.guardArmed);
  addCheck(
    'clearnet_guard_armed',
    guardOk,
    guardOk
      ? 'Fail-closed clearnet bypass guard is ARMED (fetch + Node http/https locked)'
      : 'DENIED: Clearnet bypass guard is DISARMED'
  );

  // 3. Chain ID check
  const chainOk = policy.allowedChainIds.includes(Number(intent.chainId));
  addCheck(
    'bsc_chain_allowlist',
    chainOk,
    chainOk
      ? `Chain ID ${intent.chainId} (BSC Testnet) is allowlisted`
      : `DENIED: Chain ID ${intent.chainId} is outside allowlist [${policy.allowedChainIds.join(', ')}]`
  );

  // 4. Action allowlist check
  const actionOk = policy.allowedActions.includes(intent.action);
  addCheck(
    'action_allowlist',
    actionOk,
    actionOk
      ? `Action "${intent.action}" is permitted`
      : `DENIED: Action "${intent.action}" is not in allowedActions`
  );

  // 5. Target contract / address allowlist check
  const normalizedTarget = String(intent.target || '').toLowerCase();
  const isSelf = runtimeState.agentAddress && normalizedTarget === runtimeState.agentAddress.toLowerCase();
  const knownTargetName = policy.allowedContracts[normalizedTarget] || (isSelf ? 'Agent Self-Address (Audit Ping)' : null);
  const targetOk = Boolean(knownTargetName);
  addCheck(
    'target_allowlist',
    targetOk,
    targetOk
      ? `Target ${intent.target} verified (${knownTargetName})`
      : `DENIED: Target ${intent.target} is not in allowlisted BNB Chain contracts`
  );

  // 6. Value cap check
  const valueWei = BigInt(intent.valueWei ?? 0);
  const valueOk = valueWei >= 0n && valueWei <= policy.maxValueWei;
  addCheck(
    'spending_cap',
    valueOk,
    valueOk
      ? `Value ${formatEther(valueWei)} tBNB <= cap ${formatEther(policy.maxValueWei)} tBNB`
      : `DENIED: Value ${formatEther(valueWei)} tBNB exceeds per-tx cap ${formatEther(policy.maxValueWei)} tBNB`
  );

  const allowed = checks.every((c) => c.passed);
  const failedRules = checks.filter((c) => !c.passed).map((c) => c.name);

  const payload = {
    policyId: policy.policyId,
    ts: new Date().toISOString(),
    verdict: allowed ? 'ALLOW' : 'DENY',
    failedRules,
    intent: {
      action: intent.action,
      chainId: Number(intent.chainId),
      target: intent.target,
      valueTbnb: formatEther(valueWei),
      note: intent.note || '',
    },
    checks,
  };

  const receiptHash =
    '0x' + crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');

  return { ...payload, receiptHash };
}
