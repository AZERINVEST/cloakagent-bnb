#!/usr/bin/env node
/**
 * CloakAgent — 1-Command Independent Proof Verifier
 * Verifies:
 *  1. SHA-256 preimage of proofs/routing-report-latest.json (minus reportHash & attestation) === reportHash
 *  2. EIP-191 ECDSA signature recovers attestation.signerAddress
 *  3. Ledger mixnet flow count === coverage.counts.mixnet (zero internal count drift)
 *  4. Live BSC Testnet RPC check: anchorTx.input === reportHash & DeFi WBNB.deposit tx succeeded
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { createPublicClient, http, recoverMessageAddress } from 'viem';
import { bscTestnet } from 'viem/chains';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPORT_PATH = path.join(__dirname, '..', 'proofs', 'routing-report-latest.json');
const BSC_RPC = process.env.BSC_TESTNET_RPC || 'https://bsc-testnet-rpc.publicnode.com';

async function main() {
  const raw = JSON.parse(fs.readFileSync(REPORT_PATH, 'utf8'));
  const { reportHash, attestation, ...preimage } = raw;

  // 1. Canonical SHA-256 preimage verification
  const computedHash = '0x' + crypto.createHash('sha256').update(JSON.stringify(preimage)).digest('hex');
  const hashOk = computedHash === reportHash;
  console.log(`[1/4] SHA-256 Preimage Match: ${hashOk ? 'PASS' : 'FAIL'} (${computedHash})`);

  // 2. EIP-191 signature recovery
  const recovered = await recoverMessageAddress({
    message: reportHash,
    signature: attestation.eip191Signature,
  });
  const sigOk = recovered.toLowerCase() === attestation.signerAddress.toLowerCase();
  console.log(`[2/4] EIP-191 Signature:      ${sigOk ? 'PASS' : 'FAIL'} (recovered ${recovered})`);

  // 3. Internal ledger-to-coverage count consistency
  const ledgerMixnet = raw.flowLedger.filter((f) => f.classification === 'mixnet').length;
  const countsOk = ledgerMixnet === raw.coverage.counts.mixnet;
  console.log(`[3/4] Ledger Count Parity:    ${countsOk ? 'PASS' : 'FAIL'} (ledger=${ledgerMixnet}, coverage=${raw.coverage.counts.mixnet})`);

  // 4. Live BSC Testnet RPC verification of anchor TX calldata === reportHash & WBNB DeFi TX
  const client = createPublicClient({ chain: bscTestnet, transport: http(BSC_RPC) });
  const [anchorTx, anchorRcpt, defiRcpt] = await Promise.all([
    client.getTransaction({ hash: attestation.anchorTxHash }),
    client.getTransactionReceipt({ hash: attestation.anchorTxHash }),
    client.getTransactionReceipt({ hash: raw.onChainDeFiExecution.txHash }),
  ]);
  const onChainOk =
    anchorTx.input.toLowerCase() === reportHash.toLowerCase() &&
    anchorRcpt.status === 'success' &&
    defiRcpt.status === 'success';
  console.log(`[4/4] Live BSC Testnet RPC:   ${onChainOk ? 'PASS' : 'FAIL'} (anchorBlock=${anchorRcpt.blockNumber}, defiBlock=${defiRcpt.blockNumber})`);

  const allPass = hashOk && sigOk && countsOk && onChainOk;
  console.log(`\nOVERALL VERIFICATION: ${allPass ? '4/4 PASS' : 'FAIL'}`);
  process.exit(allPass ? 0 : 1);
}

main().catch((err) => {
  console.error('[VERIFY ERROR]', err);
  process.exit(1);
});
