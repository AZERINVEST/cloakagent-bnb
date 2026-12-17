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

function parseStrictValueWei(raw) {
  if (raw === undefined || raw === null) return { ok: true, value: 0n };
  if (typeof raw === 'bigint') return raw >= 0n ? { ok: true, value: raw } : { ok: false, value: null };
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) return { ok: false, value: null };
    return { ok: true, value: BigInt(raw) };
  }
  if (typeof raw === 'string' && /^\d+$/.test(raw.trim())) {
    return { ok: true, value: BigInt(raw.trim()) };
  }
  return { ok: false, value: null };
}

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

  // 3. Chain ID check (strict integer only — no hex/array/string coercion)
  const chainOk = Number.isInteger(intent.chainId) && policy.allowedChainIds.includes(intent.chainId);
  addCheck(
    'bsc_chain_allowlist',
    chainOk,
    chainOk
      ? `Chain ID ${intent.chainId} (BSC Testnet) is allowlisted`
      : `DENIED: Chain ID ${String(intent.chainId)} is outside allowlist [${policy.allowedChainIds.join(', ')}]`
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

  // 5. Target contract / address allowlist check (strict 0x40-hex address + Object.hasOwn to prevent prototype-chain bypass)
  const rawTarget = String(intent.target || '');
  const isValidHexAddr = /^0x[0-9a-fA-F]{40}$/.test(rawTarget);
  const normalizedTarget = rawTarget.toLowerCase();
  const isSelf = isValidHexAddr && runtimeState.agentAddress && normalizedTarget === runtimeState.agentAddress.toLowerCase();
  const normalizedContracts = Object.create(null);
  for (const [k, v] of Object.entries(policy.allowedContracts || {})) {
    normalizedContracts[k.toLowerCase()] = v;
  }
  const knownTargetName = isValidHexAddr
    ? (Object.hasOwn(normalizedContracts, normalizedTarget)
        ? normalizedContracts[normalizedTarget]
        : (isSelf ? 'Agent Self-Address (Audit / Anchor)' : null))
    : null;
  const targetOk = Boolean(knownTargetName);
  addCheck(
    'target_allowlist',
    targetOk,
    targetOk
      ? `Target ${rawTarget} verified (${knownTargetName})`
      : `DENIED: Target "${rawTarget}" is invalid or not in allowlisted BNB Chain contracts`
  );

  // 6. Value cap check (strict fail-closed validation — never crashes on NaN/float/empty string)
  const parsedVal = parseStrictValueWei(intent.valueWei);
  const valueOk = parsedVal.ok && parsedVal.value <= policy.maxValueWei;
  addCheck(
    'spending_cap',
    valueOk,
    !parsedVal.ok
      ? `DENIED: Invalid or negative valueWei (${String(intent.valueWei)})`
      : valueOk
        ? `Value ${formatEther(parsedVal.value)} tBNB <= cap ${formatEther(policy.maxValueWei)} tBNB`
        : `DENIED: Value ${formatEther(parsedVal.value)} tBNB exceeds per-tx cap ${formatEther(policy.maxValueWei)} tBNB`
  );

  // 7. Optional calldata binding (binds policy receipt to exact functionSelector & SHA-256 calldataHash)
  const rawData = typeof intent.data === 'string' && /^0x[0-9a-fA-F]*$/.test(intent.data) ? intent.data.toLowerCase() : '0x';
  const functionSelector = rawData.length >= 10 ? rawData.slice(0, 10) : '0x';
  const calldataHash = '0x' + crypto.createHash('sha256').update(rawData).digest('hex');

  const allowed = checks.every((c) => c.passed);
  const failedRules = checks.filter((c) => !c.passed).map((c) => c.name);

  const payload = {
    policyId: policy.policyId,
    ts: new Date().toISOString(),
    verdict: allowed ? 'ALLOW' : 'DENY',
    failedRules,
    intent: {
      action: intent.action,
      chainId: intent.chainId,
      target: intent.target,
      valueTbnb: parsedVal.ok ? formatEther(parsedVal.value) : 'INVALID',
      functionSelector,
      calldataHash,
      note: intent.note || '',
    },
    checks,
  };

  const receiptHash =
    '0x' + crypto.createHash('sha256').update(JSON.stringify(payload)).digest('hex');

  return { ...payload, receiptHash };
}
