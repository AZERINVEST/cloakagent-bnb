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
import { parseEther } from 'viem';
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
let lastAuditFinishedAt = 0;
const AUDIT_COOLDOWN_MS = 60_000;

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
    let aborted = false;
    req.on('data', (chunk) => {
      if (aborted) return;
      raw += chunk;
      if (raw.length > 64 * 1024) {
        aborted = true;
        req.destroy();
        reject(new Error('Body too large'));
      }
    });
    req.on('end', () => {
      if (aborted) return;
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', (err) => {
      if (!aborted) reject(err);
    });
  });
}

const server = http.createServer(async (req, res) => {
  let urlObj;
  try {
    urlObj = new URL(req.url || '/', 'http://localhost');
  } catch {
    return sendJson(res, 400, { error: 'Malformed request URL' });
  }
  const pathname = urlObj.pathname;

  // Healthcheck
  if (req.method === 'GET' && pathname === '/health') {
    const report = readLatestReport();
    return sendJson(res, 200, {
      ok: true,
      service: 'cloakagent-bnb',
      version: '2.0.0',
      sourceCommit: process.env.RENDER_GIT_COMMIT || 'local-dev',
      hasVerifiedReport: Boolean(report),
      reportHash: report?.reportHash || null,
      auditInProgress,
    });
  }

  // Latest verified report (served at both /api/report and /proofs/routing-report-latest.json)
  if (req.method === 'GET' && (pathname === '/api/report' || pathname === '/proofs/routing-report-latest.json')) {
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
      // Derive agentAddress strictly server-side (never trust client-supplied agentAddress)
      const agentAddr =
        report?.bnbFlows?.policyGatedSign?.signerAddress ||
        report?.onChainBroadcastProof?.from ||
        '0x938cdF624C3e0A1Bf0406b01Ae4d90780b0833e4';

      const runtimeState = {
        tunnelState: body.tunnelState || 'READY',
        guardArmed: body.guardArmed !== undefined ? Boolean(body.guardArmed) : true,
        iprAddress: report?.ipComparison?.iprAddress || '8TNpJ6hrK64XwEUbP6nM6mYQYE1Ju4ScqwinY5Mwg3Bd',
        agentAddress: agentAddr,
      };

      // Exact decimal string parsing via viem parseEther (prevents float rounding cap bypass)
      const rawValStr = body.valueTbnb === undefined || body.valueTbnb === null ? '0' : String(body.valueTbnb).trim();
      let valueWei = 'INVALID';
      if (/^\d+(\.\d{1,18})?$/.test(rawValStr)) {
        try {
          valueWei = parseEther(rawValStr);
        } catch {
          valueWei = 'INVALID';
        }
      }

      const chainId = Number.isInteger(body.chainId)
        ? body.chainId
        : body.chainId === undefined
          ? 97
          : body.chainId;

      const receipt = evaluateAgentPolicy(
        {
          action: String(body.action || 'wbnb_deposit'),
          chainId,
          target: String(body.target || agentAddr),
          valueWei,
          note: String(body.note || ''),
        },
        runtimeState,
        DEFAULT_POLICY
      );
      return sendJson(res, 200, { mode: 'interactive_policy_simulator', ...receipt });
    } catch (err) {
      return sendJson(res, 400, { error: err.message });
    }
  }

  // Require admin token for live audit mutation in production (prevents public DoS / proof drift)
  if (req.method === 'POST' && pathname === '/api/audit/run') {
    const adminToken = process.env.CLOAKAGENT_ADMIN_TOKEN;
    const authHeader = String(req.headers.authorization || '');
    if (!adminToken || authHeader !== `Bearer ${adminToken}`) {
      return sendJson(res, 403, {
        error: 'Immutable Proof Mode: public live audit trigger is disabled on hosted demo. Run `npm run audit` locally to reproduce.',
      });
    }
    if (auditInProgress) {
      return sendJson(res, 409, { error: 'A live Nym Mixnet audit is already running. Please wait ~35s.' });
    }
    const sinceLast = Date.now() - lastAuditFinishedAt;
    if (lastAuditFinishedAt > 0 && sinceLast < AUDIT_COOLDOWN_MS) {
      const waitSec = Math.ceil((AUDIT_COOLDOWN_MS - sinceLast) / 1000);
      return sendJson(res, 429, { error: `Audit cooldown active. Retry in ${waitSec}s.` });
    }
    auditInProgress = true;
    const scriptPath = path.join(__dirname, 'scripts', 'run-audit.mjs');
    execFile(process.execPath, [scriptPath], { timeout: 120_000 }, (err, stdout, stderr) => {
      auditInProgress = false;
      lastAuditFinishedAt = Date.now();
      if (res.writableEnded) return;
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
  const resolvedPublic = path.resolve(PUBLIC_DIR);
  const filePath = pathname === '/' || pathname === '/proof'
    ? path.join(resolvedPublic, 'index.html')
    : path.resolve(resolvedPublic, '.' + path.normalize(pathname));

  if (!filePath.startsWith(resolvedPublic + path.sep) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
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
