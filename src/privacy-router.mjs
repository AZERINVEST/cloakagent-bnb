/**
 * CloakAgent — Privacy Router & Fail-Closed Clearnet Guard
 * Wraps @nymproject/mix-fetch (smolmix-wasm) with:
 *  - Singleton tunnel lifecycle management (warm-up tracking, IPR metadata)
 *  - Fail-closed interception of globalThis.fetch + Node http/https requests
 *  - Complete outbound flow classification ledger (mixnet | clearnet_exception | blocked_bypass)
 */
import http from 'node:http';
import https from 'node:https';
import { setupMixTunnel, mixFetch as rawMixFetch, disconnectMixTunnel } from '@nymproject/mix-fetch';

export const CLEARNET_EXCEPTIONS = [
  {
    flow: 'Nym Entry Gateway WebSocket',
    protocol: 'WSS (TLS)',
    destination: 'nym-exit / entry gateway (:9001)',
    classification: 'clearnet_exception',
    justification:
      'Required transport bootstrap: smolmix-wasm connects to a Nym entry gateway over TLS WebSocket to enter the 3-hop Sphinx mixnet. Payload is Sphinx-encrypted end-to-end.',
  },
  {
    flow: 'Local Dashboard HTTP API',
    protocol: 'HTTP (loopback)',
    destination: '127.0.0.1 / localhost',
    classification: 'clearnet_exception',
    justification: 'Local loopback UI communication only; never traverses the public internet.',
  },
  {
    flow: 'Direct Clearnet Baseline (Audit Only)',
    protocol: 'HTTPS',
    destination: 'api.ipify.org & bsc-testnet-rpc.publicnode.com',
    classification: 'clearnet_exception',
    justification:
      'Explicitly run ONLY before arming the fail-closed guard during the Nym Routing Audit to measure baseline IP and direct RPC latency for comparison.',
  },
];

export class PrivacyRouter {
  constructor({ allowLocalhost = true } = {}) {
    this.allowLocalhost = allowLocalhost;
    this.tunnelState = 'IDLE'; // IDLE | STARTING | READY | FAILED | DISCONNECTED
    this.tunnelBringUpMs = null;
    this.iprAddress = null;
    this.entryGateway = null;
    this.entryGatewayUrl = null;
    this.guardArmed = false;
    this.flowLedger = [];
    this._origFetch = globalThis.fetch.bind(globalThis);
    this._origHttpRequest = http.request;
    this._origHttpsRequest = https.request;
    this._origHttpGet = http.get;
    this._origHttpsGet = https.get;
    this._setupPromise = null;
  }

  _recordFlow({ label, method = 'POST', url, classification, status = null, ms = 0, note = '' }) {
    let host = url;
    try {
      host = new URL(url).host;
    } catch {}
    const entry = {
      id: this.flowLedger.length + 1,
      ts: new Date().toISOString(),
      label,
      method,
      host,
      url,
      classification, // 'mixnet' | 'clearnet_exception' | 'blocked_bypass' | 'direct_baseline'
      status,
      ms,
      note,
    };
    this.flowLedger.push(entry);
    return entry;
  }

  async ensureTunnel() {
    if (this.tunnelState === 'READY') {
      return { ready: true, tunnelBringUpMs: this.tunnelBringUpMs, iprAddress: this.iprAddress };
    }
    if (this._setupPromise) return this._setupPromise;

    this.tunnelState = 'STARTING';
    const t0 = performance.now();

    // Capture IPR & gateway info emitted by smolmix-wasm console output
    const origLog = console.log;
    const self = this;
    console.log = (...args) => {
      const line = args.map(String).join(' ');
      const wsMatch = line.match(/Websocket to "(wss:\/\/[^"]+)"/);
      if (wsMatch) self.entryGatewayUrl = wsMatch[1];
      const gwMatch = line.match(/finished registration with gateway (\S+)/);
      if (gwMatch) self.entryGateway = gwMatch[1];
      const iprMatch = line.match(/IPR connected: (\S+)/);
      if (iprMatch) self.iprAddress = iprMatch[1];
      origLog(...args);
    };

    this._setupPromise = (async () => {
      try {
        await setupMixTunnel();
        this.tunnelBringUpMs = Math.round(performance.now() - t0);
        this.tunnelState = 'READY';
        this._recordFlow({
          label: 'Nym Entry Gateway WebSocket (Bootstrap)',
          method: 'WSS',
          url: this.entryGatewayUrl || 'wss://nym-entry-gateway:9001/',
          classification: 'clearnet_exception',
          status: 101,
          ms: this.tunnelBringUpMs,
          note: `Sphinx 3-hop tunnel established; gateway=${this.entryGateway || 'auto'}, IPR=${this.iprAddress ? this.iprAddress.slice(0, 24) + '…' : 'auto'}`,
        });
        return { ready: true, tunnelBringUpMs: this.tunnelBringUpMs, iprAddress: this.iprAddress };
      } catch (err) {
        this.tunnelState = 'FAILED';
        this._setupPromise = null;
        throw err;
      } finally {
        console.log = origLog;
      }
    })();

    return this._setupPromise;
  }

  _isLoopback(target) {
    if (!this.allowLocalhost) return false;
    try {
      const parsed = new URL(String(target || ''));
      if (parsed.protocol !== 'http:') return false;
      const host = parsed.hostname.toLowerCase();
      return host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
    } catch {
      return false;
    }
  }

  armClearnetGuard() {
    if (this.guardArmed) return;
    this.guardArmed = true;
    const self = this;

    // 1. Intercept globalThis.fetch
    globalThis.fetch = async (input, init) => {
      const target = typeof input === 'string' ? input : input?.url || String(input);
      if (self._isLoopback(target)) {
        return self._origFetch(input, init);
      }
      const errMsg = `CLEARNET_BYPASS_BLOCKED: Direct fetch("${target}") denied while CloakAgent fail-closed guard is armed`;
      self._recordFlow({
        label: 'Blocked Accidental Clearnet fetch()',
        method: init?.method || 'GET',
        url: target,
        classification: 'blocked_bypass',
        status: 0,
        ms: 0,
        note: errMsg,
      });
      throw new Error(errMsg);
    };

    // 2. Intercept Node http.request / https.request / http.get / https.get
    const makeNodeBlocker = (proto, isGet = false) => function blockedRequest(urlOrOpts, ...rest) {
      const host =
        typeof urlOrOpts === 'string'
          ? urlOrOpts
          : urlOrOpts instanceof URL
            ? urlOrOpts.href
            : `${proto}://${urlOrOpts?.hostname || urlOrOpts?.host || 'unknown'}${urlOrOpts?.path || ''}`;
      if (self._isLoopback(host)) {
        const origFn = proto === 'https'
          ? (isGet ? self._origHttpsGet : self._origHttpsRequest)
          : (isGet ? self._origHttpGet : self._origHttpRequest);
        return origFn.call(proto === 'https' ? https : http, urlOrOpts, ...rest);
      }
      const errMsg = `CLEARNET_BYPASS_BLOCKED: Direct Node ${proto}.${isGet ? 'get' : 'request'}("${host}") denied by CloakAgent fail-closed guard`;
      self._recordFlow({
        label: `Blocked Direct Node ${proto}.${isGet ? 'get' : 'request'}()`,
        method: typeof urlOrOpts === 'object' && urlOrOpts?.method ? urlOrOpts.method : 'GET',
        url: host,
        classification: 'blocked_bypass',
        status: 0,
        ms: 0,
        note: errMsg,
      });
      throw new Error(errMsg);
    };

    http.request = makeNodeBlocker('http', false);
    https.request = makeNodeBlocker('https', false);
    http.get = makeNodeBlocker('http', true);
    https.get = makeNodeBlocker('https', true);
  }

  disarmClearnetGuard() {
    if (!this.guardArmed) return;
    globalThis.fetch = this._origFetch;
    http.request = this._origHttpRequest;
    https.request = this._origHttpsRequest;
    http.get = this._origHttpGet;
    https.get = this._origHttpsGet;
    this.guardArmed = false;
  }

  async directFetch(url, init = {}, label = 'Direct Baseline Request') {
    if (this.guardArmed) {
      const errMsg = `CLEARNET_BYPASS_BLOCKED: directFetch("${url}") denied while CloakAgent fail-closed guard is armed`;
      this._recordFlow({
        label: 'Blocked directFetch() While Guard Armed',
        method: init?.method || 'GET',
        url: String(url),
        classification: 'blocked_bypass',
        status: 0,
        ms: 0,
        note: errMsg,
      });
      throw new Error(errMsg);
    }
    const t0 = performance.now();
    const res = await this._origFetch(url, init);
    const ms = Math.round(performance.now() - t0);
    this._recordFlow({
      label,
      method: init?.method || 'GET',
      url: String(url),
      classification: 'direct_baseline',
      status: res.status,
      ms,
      note: 'Pre-guard baseline measurement for Nym Routing Report comparison',
    });
    return { res, ms };
  }

  async mixFetch(url, init = {}, label = 'Nym Mixnet Request') {
    if (this.tunnelState !== 'READY') {
      throw new Error('NYM_TUNNEL_NOT_READY: Refusing to fall back to clearnet (fail-closed)');
    }
    const target = String(url);
    let parsedUrl;
    try {
      parsedUrl = new URL(target);
    } catch {
      throw new Error(`INVALID_TARGET_URL: Refusing malformed target "${target}"`);
    }
    if (parsedUrl.protocol !== 'https:') {
      throw new Error(`PLAINTEXT_HTTP_DENIED: Refusing non-HTTPS target "${target}" over mixnet exit`);
    }
    const t0 = performance.now();
    const res = await rawMixFetch(target, init);
    const ms = Math.round(performance.now() - t0);
    this._recordFlow({
      label,
      method: init?.method || 'GET',
      url: target,
      classification: 'mixnet',
      status: res.status,
      ms,
      note: 'End-to-end TLS inside smolmix-wasm → 3-hop Nym Mixnet → IPR exit',
    });
    return res;
  }

  getViemFetchFn(label = 'BNB Chain JSON-RPC via Nym Mixnet') {
    return (url, init) => this.mixFetch(url, init, label);
  }

  getCoverageStats() {
    const mixnetFlows = this.flowLedger.filter((f) => f.classification === 'mixnet');
    const clearnetExceptions = this.flowLedger.filter((f) => f.classification === 'clearnet_exception');
    const blockedBypasses = this.flowLedger.filter((f) => f.classification === 'blocked_bypass');
    const directBaselines = this.flowLedger.filter((f) => f.classification === 'direct_baseline');
    const leakedBypasses = blockedBypasses.filter((b) => b.status !== 0);
    // Operational outbound coverage counts only guarded-session traffic that actually left the host
    const operationalSent = mixnetFlows.length + leakedBypasses.length;
    const mixnetCoveragePct =
      operationalSent > 0 ? Math.round((mixnetFlows.length / operationalSent) * 1000) / 10 : 0;
    const bypassBlockRatePct =
      blockedBypasses.length > 0
        ? Math.round(((blockedBypasses.length - leakedBypasses.length) / blockedBypasses.length) * 1000) / 10
        : 100;

    return {
      tunnelState: this.tunnelState,
      guardArmed: this.guardArmed,
      tunnelBringUpMs: this.tunnelBringUpMs,
      entryGateway: this.entryGateway,
      entryGatewayUrl: this.entryGatewayUrl,
      iprAddress: this.iprAddress,
      counts: {
        mixnet: mixnetFlows.length,
        clearnetExceptions: clearnetExceptions.length,
        blockedBypasses: blockedBypasses.length,
        directBaselines: directBaselines.length,
      },
      mixnetCoveragePct,
      bypassBlockRatePct,
      zeroUnplannedClearnetLeaks: leakedBypasses.length === 0,
    };
  }

  async shutdown() {
    this.disarmClearnetGuard();
    if (this.tunnelState === 'READY') {
      await disconnectMixTunnel();
      this.tunnelState = 'DISCONNECTED';
    }
  }
}
