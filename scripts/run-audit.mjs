#!/usr/bin/env node
/**
 * Runs a live Nym Mixnet v3 + BNB Smart Chain Testnet 4-flow routing audit
 * and writes the tamper-evident SHA-256 report to proofs/routing-report-latest.json.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { runFullRoutingAudit } from '../src/evidence-engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const outPath = path.join(__dirname, '..', 'proofs', 'routing-report-latest.json');

console.log('[CloakAgent] Starting LIVE Nym Mixnet v3 + BNB Smart Chain Testnet Routing Audit...');
const report = await runFullRoutingAudit({ savePath: outPath });

console.log('\n=== CLOAKAGENT ROUTING AUDIT COMPLETE ===');
console.log(`Verdict:      ${report.verdict}`);
console.log(`Report Hash:  ${report.reportHash}`);
console.log(`IP Masked:    ${report.ipComparison.directClearnetIp} -> ${report.ipComparison.nymMixnetExitIp} (${report.ipComparison.ipMasked ? 'PASS' : 'FAIL'})`);
console.log(`Bypass Guard: ${report.bypassDetection.allVectorsBlocked ? `${report.bypassDetection.tests.length}/${report.bypassDetection.tests.length} BLOCKED (FAIL-CLOSED)` : 'FAIL'}`);
console.log(`Latency Comparison:`);
for (const row of report.latencyComparison) {
  console.log(`  - ${row.flow}: direct ${row.directMs} ms vs mixnet ${row.mixnetMs} ms (+${row.overheadMs} ms) | ${row.result}`);
}
console.log(`Saved to: ${outPath}`);
process.exit(report.verdict === 'PASS' ? 0 : 1);
