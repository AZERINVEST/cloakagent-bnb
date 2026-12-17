#!/usr/bin/env node
/**
 * CloakAgent — Production HTTP Server + API + /proof Route
 * Serves the Linear Dark / Light Web Dashboard and exposes:
 *  - GET  /health              -> Render keep-alive health check
 *  - GET  /api/report          -> Latest verified Nym Mixnet + BSC Testnet routing report
 *  - POST /api/policy/evaluate -> Live deterministic Policy Engine evaluation + SHA-256 receipt
 *  - POST /api/audit/run       -> Triggers a fresh live Nym Mixnet + BSC Testnet 4-flow audit (isolated child process so WASM tunnel stays clean)
 */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { evaluateAgentPolicy, DEFAULT_POLICY } from './src/policy-engine.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const REPORT_PATH = path.join(__dirname, 'proofs', 'routing-report-latest.json');
const PORT = Number(process.env.PORT || 3097);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

let auditInProgress = false;

function readLatestReport() {
  if (!fs.existsSync(REPORT_PATH)) return null;
  try {
    return JSON.parse(fs.readFileSync(REPORT_PATH, 'utf8'));
  } catch {
    return null;
  }
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data, (_, v) => (typeof v === 'bigint' ? v.toString() : v));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 64 * 1024) reject(new Error('Body too large'));
    });
    req.on('end', () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  // Healthcheck
  if (req.method === 'GET' && pathname === '/health') {
    const report = readLatestReport();
    return sendJson(res, 200, {
      ok: true,
      service: 'cloakagent-bnb',
      version: '1.0.0',
      hasVerifiedReport: Boolean(report),
      reportHash: report?.reportHash || null,
      auditInProgress,
    });
  }

  // Latest verified report
  if (req.method === 'GET' && pathname === '/api/report') {
    const report = readLatestReport();
    if (!report) {
      return sendJson(res, 404, { error: 'No verified routing report yet. Run npm run audit.' });
    }
    return sendJson(res, 200, report);
  }

  // Policy Engine live evaluation
  if (req.method === 'POST' && pathname === '/api/policy/evaluate') {
    try {
      const body = await readBody(req);
      const report = readLatestReport();
      const agentAddr =
        body.agentAddress ||
        report?.bnbFlows?.policyGatedSign?.signerAddress ||
        '0x70997970C51812dc3A010C7d01b50e0d17dc79C8';

      const runtimeState = {
        tunnelState: body.tunnelState || 'READY',
        guardArmed: body.guardArmed !== undefined ? Boolean(body.guardArmed) : true,
        iprAddress: report?.ipComparison?.iprAddress || '8TNpJ6hrK64XwEUbP6nM6mYQYE1Ju4ScqwinY5Mwg3Bd',
        agentAddress: agentAddr,
      };

      const valueEth = Number(body.valueTbnb ?? 0);
      const valueWei = Number.isFinite(valueEth) && valueEth >= 0
        ? BigInt(Math.round(valueEth * 1e9)) * 1_000_000_000n
        : -1n;

      const receipt = evaluateAgentPolicy(
        {
          action: String(body.action || 'self_audit_ping'),
          chainId: Number(body.chainId ?? 97),
          target: String(body.target || agentAddr),
          valueWei,
          note: String(body.note || ''),
        },
        runtimeState,
        DEFAULT_POLICY
      );
      return sendJson(res, 200, receipt);
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Run fresh live Nym Mixnet + BSC Testnet audit in isolated child process
  if (req.method === 'POST' && pathname === '/api/audit/run') {
    if (auditInProgress) {
      return sendJson(res, 409, { error: 'A live Nym Mixnet audit is already running. Please wait ~35s.' });
    }
    auditInProgress = true;
    const scriptPath = path.join(__dirname, 'scripts', 'run-audit.mjs');
    execFile(process.execPath, [scriptPath], { timeout: 120_000 }, (err, stdout, stderr) => {
      auditInProgress = false;
      const report = readLatestReport();
      if (err || !report) {
        return sendJson(res, 500, {
          error: 'Live Nym Mixnet audit failed',
          detail: (stderr || err?.message || '').slice(0, 600),
        });
      }
      return sendJson(res, 200, report);
    });
    return;
  }

  // Static files & SPA routes (/ and /proof)
  let filePath = pathname === '/' || pathname === '/proof'
    ? path.join(PUBLIC_DIR, 'index.html')
    : path.join(PUBLIC_DIR, path.normalize(pathname).replace(/^(\.\.[/\\])+/, ''));

  if (!filePath.startsWith(PUBLIC_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    return res.end('Not Found');
  }

  const ext = path.extname(filePath);
  res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream' });
  fs.createReadStream(filePath).pipe(res);
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`[CloakAgent] Dashboard & /proof server live at http://127.0.0.1:${PORT}`);
});
