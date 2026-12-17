import test from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import { PrivacyRouter } from '../src/privacy-router.mjs';
import { evaluateAgentPolicy } from '../src/policy-engine.mjs';

test('PrivacyRouter fails closed when tunnel is not READY', async () => {
  const router = new PrivacyRouter();
  await assert.rejects(
    () => router.mixFetch('https://bsc-testnet-rpc.publicnode.com'),
    /NYM_TUNNEL_NOT_READY/
  );
});

test('PrivacyRouter denies plaintext HTTP targets over mixnet exit', async () => {
  const router = new PrivacyRouter();
  router.tunnelState = 'READY';
  await assert.rejects(
    () => router.mixFetch('http://example.com'),
    /PLAINTEXT_HTTP_DENIED/
  );
});

test('Clearnet guard blocks both globalThis.fetch and node:https.get fail-closed', async () => {
  const router = new PrivacyRouter({ allowLocalhost: true });
  router.armClearnetGuard();
  try {
    await assert.rejects(
      () => fetch('https://api.ipify.org?format=json'),
      /CLEARNET_BYPASS_BLOCKED/
    );
    assert.throws(
      () => https.get('https://api.ipify.org?format=json'),
      /CLEARNET_BYPASS_BLOCKED/
    );
    const stats = router.getCoverageStats();
    assert.equal(stats.counts.blockedBypasses, 2);
    assert.equal(stats.zeroUnplannedClearnetLeaks, true);
  } finally {
    router.disarmClearnetGuard();
  }
});

test('PolicyEngine allows valid BSC Testnet intent when Nym tunnel & guard are active', () => {
  const runtimeState = {
    tunnelState: 'READY',
    guardArmed: true,
    iprAddress: '8TNpJ6hrK64XwEUbP6nM6mYQYE1Ju4ScqwinY5Mwg3Bd',
    agentAddress: '0x1111111111111111111111111111111111111111',
  };
  const receipt = evaluateAgentPolicy(
    {
      action: 'self_audit_ping',
      chainId: 97,
      target: runtimeState.agentAddress,
      valueWei: 0n,
    },
    runtimeState
  );
  assert.equal(receipt.verdict, 'ALLOW');
  assert.equal(receipt.failedRules.length, 0);
  assert.match(receipt.receiptHash, /^0x[0-9a-f]{64}$/);
});

test('PolicyEngine denies over-cap spending, wrong chain, unapproved target, and tunnel outage', () => {
  const baseState = {
    tunnelState: 'READY',
    guardArmed: true,
    iprAddress: 'ipr-test',
    agentAddress: '0x1111111111111111111111111111111111111111',
  };

  // Over cap (> 0.005 tBNB)
  const overCap = evaluateAgentPolicy(
    {
      action: 'wbnb_deposit',
      chainId: 97,
      target: '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd',
      valueWei: 10_000_000_000_000_000n,
    },
    baseState
  );
  assert.equal(overCap.verdict, 'DENY');
  assert.ok(overCap.failedRules.includes('spending_cap'));

  // Tunnel outage (fail-closed)
  const outage = evaluateAgentPolicy(
    {
      action: 'self_audit_ping',
      chainId: 97,
      target: baseState.agentAddress,
      valueWei: 0n,
    },
    { ...baseState, tunnelState: 'FAILED' }
  );
  assert.equal(outage.verdict, 'DENY');
  assert.ok(outage.failedRules.includes('nym_mixnet_ready'));

  // Unapproved target + wrong chain
  const badTarget = evaluateAgentPolicy(
    {
      action: 'wbnb_deposit',
      chainId: 1,
      target: '0x2222222222222222222222222222222222222222',
      valueWei: 0n,
    },
    baseState
  );
  assert.equal(badTarget.verdict, 'DENY');
  assert.ok(badTarget.failedRules.includes('bsc_chain_allowlist'));
  assert.ok(badTarget.failedRules.includes('target_allowlist'));
});
