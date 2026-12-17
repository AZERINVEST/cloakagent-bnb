/* CloakAgent Client UI — Live Nym Routing Report, Policy Simulator & /proof Viewer */
let currentReport = null;

function escHtml(str) {
  return String(str ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function highlightJson(obj) {
  const json = escHtml(JSON.stringify(obj, null, 2));
  return json.replace(
    /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
    (match) => {
      if (match.endsWith(':')) return `<span class="jk">${match}</span>`;
      if (match === '"ALLOW"' || match === '"PASS"') return `<span class="j-allow">${match}</span>`;
      if (match === '"DENY"' || match === '"FAIL"') return `<span class="j-deny">${match}</span>`;
      if (match.startsWith('"')) return `<span class="js">${match}</span>`;
      if (/true|false|null/.test(match)) return `<span class="jb">${match}</span>`;
      return `<span class="jn">${match}</span>`;
    }
  );
}

function setTab(tab) {
  const isProof = tab === 'proof';
  document.getElementById('view-overview').classList.toggle('hidden', isProof);
  document.getElementById('view-proof').classList.toggle('hidden', !isProof);
  document.getElementById('tab-overview').classList.toggle('active', !isProof);
  document.getElementById('tab-proof').classList.toggle('active', isProof);
  document.getElementById('tab-overview').setAttribute('aria-selected', String(!isProof));
  document.getElementById('tab-proof').setAttribute('aria-selected', String(isProof));
  const targetPath = isProof ? '/proof' : '/';
  if (window.location.pathname !== targetPath) {
    window.history.replaceState({}, '', targetPath);
  }
}

function renderReport(report) {
  currentReport = report;
  const pass = report.verdict === 'PASS';
  const covPct = report.coverage?.mixnetCoveragePct ?? 0;
  const c = report.coverage?.counts || {};
  const blockedCount = report.bypassDetection.tests.filter((t) => t.blocked).length;
  const totalBypass = report.bypassDetection.tests.length;

  const banner = document.getElementById('status-banner');
  banner.className = `status-banner ${pass ? 'pass' : 'deny'}`;
  document.getElementById('status-dot').className = `dot ${pass ? '' : 'red'}`;
  document.getElementById('status-title').textContent = pass
    ? `VERIFIED PASS — ${covPct}% of instrumented guarded BNB RPC/API flows routed via 3-hop Nym Mixnet`
    : `VERIFICATION FAILED — Coverage ${covPct}% · Inspect routing report below`;
  document.getElementById('status-sub').textContent =
    `${c.mixnet || 0} mixnet · ${c.directBaselines || 0} pre-guard baselines · ${c.clearnetExceptions || 0} Sphinx bootstrap · ${blockedCount}/${totalBypass} bypass vectors blocked · ${report.generatedAt}`;
  document.getElementById('status-hash').textContent = `SHA-256 ${report.reportHash.slice(0, 22)}…`;

  // KPIs
  document.getElementById('kpi-ip').textContent = report.ipComparison.ipMasked ? 'MASKED (PASS)' : 'EXPOSED';
  document.getElementById('kpi-ip-sub').textContent =
    `${report.ipComparison.directClearnetIp} → ${report.ipComparison.nymMixnetExitIp}`;

  document.getElementById('kpi-bypass').textContent = `${blockedCount}/${totalBypass} BLOCKED`;
  document.getElementById('kpi-bypass-sub').textContent = 'fetch() · loopback-spoof · node:https';

  const mcRow = report.latencyComparison[2];
  document.getElementById('kpi-multicall').textContent = mcRow ? `${mcRow.mixnetMs} ms` : '—';
  document.getElementById('kpi-multicall-sub').textContent =
    `5 BSC contract reads packed into 1 Mixnet RTT`;

  const signer = report.attestation?.signerAddress || report.bnbFlows?.policyGatedSign?.signerAddress || '';
  document.getElementById('kpi-signer').textContent = signer ? `${signer.slice(0, 10)}…${signer.slice(-6)}` : 'Local Signer';
  document.getElementById('rpc-label').textContent = report.chain?.rpc || '';

  // Verified On-Chain DeFi Execution & Anchored Proof
  const onchainSec = document.getElementById('onchain-proof-section');
  const defi = report.onChainDeFiExecution;
  const att = report.attestation;
  if (defi && defi.verified) {
    onchainSec.classList.remove('hidden');
    document.getElementById('onchain-explorer-link').href = defi.explorerUrl;
    const anchorLink = document.getElementById('anchor-explorer-link');
    if (att?.anchorExplorerUrl) {
      anchorLink.href = att.anchorExplorerUrl;
      anchorLink.classList.remove('hidden');
    } else {
      anchorLink.classList.add('hidden');
    }

    const rows = [
      `<tr>
        <td><strong>${escHtml(defi.action)}</strong><div class="mono" style="font-size:11px;color:var(--text-muted)">${escHtml(defi.contract.slice(0, 14))}…</div></td>
        <td class="mono"><a href="${escHtml(defi.explorerUrl)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent)">${escHtml(defi.txHash.slice(0, 14))}…${escHtml(defi.txHash.slice(-8))}</a></td>
        <td class="mono">${escHtml(defi.blockNumber)}</td>
        <td class="mono c-green">WBNB: ${escHtml(defi.wbnbBalanceBefore)} → ${escHtml(defi.wbnbBalanceAfter)} (${defi.broadcastMs}ms / ${defi.confirmTotalMs}ms)</td>
        <td class="mono">${escHtml(defi.nymExitIp)}</td>
        <td><span class="tag ${defi.clearnetGuardArmed ? 'tag-mixnet' : 'tag-blocked'}">${defi.clearnetGuardArmed ? 'ARMED' : 'OFF'}</span></td>
      </tr>`,
    ];
    if (att?.anchorTxHash) {
      rows.push(`<tr>
        <td><strong>On-Chain reportHash Anchor</strong><div class="mono" style="font-size:11px;color:var(--text-muted)">EIP-191 signed by ${escHtml(att.signerAddress.slice(0, 10))}…</div></td>
        <td class="mono"><a href="${escHtml(att.anchorExplorerUrl)}" target="_blank" rel="noopener noreferrer" style="color:var(--accent)">${escHtml(att.anchorTxHash.slice(0, 14))}…${escHtml(att.anchorTxHash.slice(-8))}</a></td>
        <td class="mono">${escHtml(att.anchorBlockNumber)}</td>
        <td class="mono c-accent">tx.input === ${escHtml(report.reportHash.slice(0, 18))}… (${att.anchorConfirmMs}ms)</td>
        <td class="mono">${escHtml(att.nymExitIp)}</td>
        <td><span class="tag tag-mixnet">ANCHORED</span></td>
      </tr>`);
    }
    document.getElementById('onchain-tbody').innerHTML = rows.join('');
  } else {
    onchainSec.classList.add('hidden');
  }

  // Latency Table
  document.getElementById('latency-tbody').innerHTML = report.latencyComparison
    .map(
      (r) => `
      <tr>
        <td><strong>${escHtml(r.flow)}</strong></td>
        <td class="mono">${r.directMs} ms</td>
        <td class="mono c-accent">${r.mixnetMs} ms</td>
        <td class="mono c-amber">+${r.overheadMs} ms</td>
        <td class="mono" style="font-size:12px">${escHtml(r.result)}</td>
      </tr>`
    )
    .join('');

  // Bypass Tests Table
  document.getElementById('bypass-tbody').innerHTML = report.bypassDetection.tests
    .map(
      (t) => `
      <tr>
        <td class="mono">${escHtml(t.vector)}</td>
        <td><span class="tag ${t.blocked ? 'tag-mixnet' : 'tag-blocked'}">${t.blocked ? 'BLOCKED' : 'LEAKED'}</span></td>
        <td class="mono" style="font-size:11.5px;color:var(--text-muted)">${escHtml(t.error)}</td>
      </tr>`
    )
    .join('');

  // Threat Model
  document.getElementById('threat-protected').innerHTML = report.threatModel.protected
    .map((x) => `<li>${escHtml(x)}</li>`)
    .join('');
  document.getElementById('threat-not-protected').innerHTML = report.threatModel.notProtected
    .map((x) => `<li>${escHtml(x)}</li>`)
    .join('');

  // Clearnet Exceptions
  document.getElementById('exceptions-tbody').innerHTML = report.clearnetExceptions
    .map(
      (e) => `
      <tr>
        <td><strong>${escHtml(e.flow)}</strong></td>
        <td class="mono">${escHtml(e.protocol)}</td>
        <td class="mono" style="font-size:12px">${escHtml(e.destination)}</td>
        <td style="color:var(--text-muted)">${escHtml(e.justification)}</td>
      </tr>`
    )
    .join('');

  // Outbound Flow Ledger
  const tagMap = {
    mixnet: ['tag-mixnet', 'MIXNET'],
    blocked_bypass: ['tag-blocked', 'BLOCKED_BYPASS'],
    clearnet_exception: ['tag-exception', 'CLEARNET_EXC'],
    direct_baseline: ['tag-baseline', 'BASELINE'],
  };
  document.getElementById('ledger-tbody').innerHTML = report.flowLedger
    .map((f) => {
      const [cls, label] = tagMap[f.classification] || ['tag-baseline', f.classification];
      return `
      <tr>
        <td class="mono">${f.id}</td>
        <td><span class="tag ${cls}">${label}</span></td>
        <td>${escHtml(f.label)}</td>
        <td class="mono" style="font-size:12px">${escHtml(f.host)}</td>
        <td class="mono">${f.status === 0 ? 'DENIED' : f.status}</td>
        <td class="mono">${f.ms} ms</td>
      </tr>`;
    })
    .join('');

  // Raw Proof JSON
  document.getElementById('proof-json').innerHTML = highlightJson({
    reportHash: report.reportHash,
    attestation: report.attestation || null,
    verdict: report.verdict,
    generatedAt: report.generatedAt,
    onChainDeFiExecution: report.onChainDeFiExecution || null,
    ipComparison: report.ipComparison,
    bypassDetection: report.bypassDetection,
    coverage: report.coverage,
    bnbFlows: report.bnbFlows,
  });

  // Seed initial Policy Receipt
  if (report.policyVerification?.receipts?.[0]) {
    renderPolicyReceipt(report.policyVerification.receipts[0]);
  }
}

function renderPolicyReceipt(receipt) {
  const badge = document.getElementById('policy-verdict-badge');
  const ok = receipt.verdict === 'ALLOW';
  badge.className = `tag ${ok ? 'tag-mixnet' : 'tag-blocked'}`;
  badge.textContent = ok ? 'ALLOW — HASH RECEIPT' : `DENY — ${receipt.failedRules.join(', ')}`;
  document.getElementById('policy-json').innerHTML = highlightJson(receipt);
}

async function evaluatePolicy() {
  const payload = {
    action: document.getElementById('pol-action').value,
    tunnelState: document.getElementById('pol-tunnel').value,
    target: document.getElementById('pol-target').value.trim(),
    valueTbnb: Number(document.getElementById('pol-value').value || 0),
    chainId: 97,
  };
  const res = await fetch('/api/policy/evaluate', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok || !Array.isArray(data.failedRules)) {
    const badge = document.getElementById('policy-verdict-badge');
    badge.className = 'tag tag-blocked';
    badge.textContent = `ERROR — ${data.error || res.status}`;
    document.getElementById('policy-json').innerHTML = highlightJson(data);
    return;
  }
  renderPolicyReceipt(data);
}

function applyPreset(preset) {
  const signer = currentReport?.attestation?.signerAddress || currentReport?.bnbFlows?.policyGatedSign?.signerAddress || '0x938cdF624C3e0A1Bf0406b01Ae4d90780b0833e4';
  if (preset === 'allow') {
    document.getElementById('pol-action').value = 'wbnb_deposit';
    document.getElementById('pol-tunnel').value = 'READY';
    document.getElementById('pol-target').value = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';
    document.getElementById('pol-value').value = '0.001';
  } else if (preset === 'overcap') {
    document.getElementById('pol-action').value = 'wbnb_deposit';
    document.getElementById('pol-tunnel').value = 'READY';
    document.getElementById('pol-target').value = '0xae13d989daC2f0dEbFf460aC112a837C89BAa7cd';
    document.getElementById('pol-value').value = '0.05';
  } else if (preset === 'outage') {
    document.getElementById('pol-action').value = 'self_audit_ping';
    document.getElementById('pol-tunnel').value = 'FAILED';
    document.getElementById('pol-target').value = signer;
    document.getElementById('pol-value').value = '0';
  } else if (preset === 'badtarget') {
    document.getElementById('pol-action').value = 'wbnb_deposit';
    document.getElementById('pol-tunnel').value = 'READY';
    document.getElementById('pol-target').value = '0x2222222222222222222222222222222222222222';
    document.getElementById('pol-value').value = '0.001';
  }
  evaluatePolicy();
}

async function init() {
  if (window.location.pathname === '/proof') setTab('proof');

  document.getElementById('tab-overview').addEventListener('click', () => setTab('overview'));
  document.getElementById('tab-proof').addEventListener('click', () => setTab('proof'));
  document.getElementById('btn-eval-policy').addEventListener('click', evaluatePolicy);

  document.querySelectorAll('[data-preset]').forEach((btn) => {
    btn.addEventListener('click', () => applyPreset(btn.dataset.preset));
  });

  document.getElementById('btn-theme').addEventListener('click', () => {
    const html = document.documentElement;
    const next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
    html.setAttribute('data-theme', next);
    document.getElementById('btn-theme').textContent = next === 'dark' ? 'Light' : 'Dark';
  });

  document.getElementById('btn-download-proof').addEventListener('click', () => {
    if (!currentReport) return;
    const blob = new Blob([JSON.stringify(currentReport, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `cloakagent-routing-proof-${currentReport.reportHash.slice(0, 10)}.json`;
    a.click();
  });

  try {
    const res = await fetch('/api/report');
    if (res.ok) {
      renderReport(await res.json());
    }
  } catch (err) {
    console.error('Failed to load report:', err);
  }
}

init();
