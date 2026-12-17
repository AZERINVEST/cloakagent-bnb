# CloakAgent — Private Network Layer & Policy-Gated Execution Runtime for BNB Chain AI Agents

> **BNB Chain Privacy Hackathon — Nym Track (\$10,000)**  
> Routes 100% of BNB Smart Chain Agent JSON-RPC & API traffic through the **3-hop Nym Mixnet (`@nymproject/mix-fetch@3.1.2` / `smolmix-wasm`)**, enforces a **fail-closed clearnet bypass guard**, isolates private keys locally, and emits a **SHA-256 tamper-evident Nym Routing Audit Report**.

---

## Why CloakAgent?
Blockchains are pseudonymous, yet every AI agent talking to BNB Chain over clearnet RPC leaks its **host IP address**, **request timing**, and **contract-interaction cadence** to RPC providers and network observers.

CloakAgent solves this at the **network transport layer** without trusting the RPC provider or Nym gateways with private keys:
1. **3-Hop Nym Mixnet Routing (`src/privacy-router.mjs`):** Wraps `@nymproject/mix-fetch` (`smolmix-wasm`) as a custom `viem` `fetchFn` transport.
2. **Fail-Closed Clearnet Guard:** When armed, intercepts `globalThis.fetch` **and** Node `http.request` / `https.request`. Any unapproved clearnet call is blocked (`CLEARNET_BYPASS_BLOCKED`) — **zero silent fallback**.
3. **Deterministic Agent Policy Engine (`src/policy-engine.mjs`):** Evaluates every agent action against 6 rules (`nym_mixnet_ready`, `clearnet_guard_armed`, `bsc_chain_allowlist`, `action_allowlist`, `target_allowlist`, `spending_cap ≤ 0.005 tBNB`) and emits a SHA-256 Policy Receipt (`ALLOW` / `DENY`).
4. **BNB Stack Optimization (`src/agent-runtime.mjs`):** Uses `viem` + **BSC Testnet `Multicall3` (`0xcA11bde05977b3631167028862bE2a173976CA11`)** to pack 5 DeFi contract reads (`WBNB` + `PancakeSwap V2 Router`) into **1 mixnet round-trip**, plus local EIP-155 signing (key never leaves host).

---

## Verified Live Nym Routing Report & On-Chain BSC Testnet Proof
- **Live Public Deployment:** `https://cloakagent-bnb.onrender.com` & `https://cloakagent-bnb.onrender.com/proof`
- **Tamper-Evident Artifact:** [`proofs/routing-report-latest.json`](./proofs/routing-report-latest.json)
- **SHA-256 Report Hash:** `0x0b32f0911879e2300c00cb3ba9fa04d4283c70e15a596fbbbfa4bec04fa5d399`
- **Live On-Chain BSC Testnet TX (100% via Nym Mixnet, Clearnet Guard ARMED):**
  - **BscScan Testnet:** [`0xe38c81e89b91d3f9db2574e299aa887fef1c79130ea501dcf49660299480382f`](https://testnet.bscscan.com/tx/0xe38c81e89b91d3f9db2574e299aa887fef1c79130ea501dcf49660299480382f)
  - **Block:** `148993960` · **Broadcast:** `797 ms` · **Confirmed:** `1,844 ms` · **Nym Exit IP:** `207.244.254.173`
  - **Policy Receipt SHA-256:** `0x1c9e866eb3b54d09280596b4c9eb7d681540eac08763ebfcbc2ae10c2fc81f66`
  - *Note:* Executed in a dedicated funded-burner Nym session (`0x938cdF…833e4`) preserved across ephemeral routing re-audits.
- **Source IP Comparison:** Direct `212.47.128.243` → Nym Mixnet IPR Exit **`194.182.191.207`** (`MASKED — PASS`)
- **Clearnet Bypass Injection Tests:** `3/3 BLOCKED` (`globalThis.fetch`, loopback-substring spoof `https://api.ipify.org/?host=localhost`, and `node:https.get` denied fail-closed)
- **Operational Mixnet Coverage:** `100%` (`0` unplanned clearnet leaks) · **Zero Third-Party Browser Requests** (no external Google Fonts CDN calls).

| BNB Smart Chain Testnet Flow | Direct Clearnet | Nym Mixnet (3-Hop) | Overhead | Verified Output |
|---|---:|---:|---:|---|
| 1. Network Sync (`eth_chainId` + `eth_blockNumber`) | 165 ms | 13,446 ms | +13,281 ms | `chainId=97`, `block=148994593` |
| 2. Treasury & Agent Balance (`eth_getBalance`) | 311 ms | 1,372 ms | +1,061 ms | `56,874.86 tBNB` |
| 3. BNB `Multicall3` DeFi Snapshot (`5 calls → 1 RTT`) | 118 ms | 1,474 ms | +1,356 ms | `WBNB (18 dec)` + `PancakeV2 Factory` |
| 4. Policy-Gated Local EIP-155 Sign + Gas Estimate | 161 ms | 3,195 ms | +3,034 ms | `gas=21566`, local signed raw tx |

### Honest Threat Model & Clearnet Exceptions
- **Protected:** Source IP hidden from BSC RPC & APIs; network timing/packet correlation obscured by 3-hop Sphinx mixnet; accidental clearnet leaks blocked fail-closed; private key never leaves host.
- **NOT Protected (Explicit Scope):** On-chain wallet addresses, amounts, and calldata remain public on BNB Chain; Nym entry gateway sees the Sphinx-encrypted WebSocket bootstrap; Nym IPR exit sees destination hostname (TLS remains end-to-end encrypted inside `smolmix-wasm`).
- **Clearnet Exceptions:** (1) Nym entry gateway WSS bootstrap (`:9001`), (2) local loopback UI (`127.0.0.1`), (3) pre-guard direct baseline measurement during audit only.

---

## Quick Start (Node.js 22+)
```bash
npm install
npm test          # 5/5 fail-closed security & policy unit tests
npm run audit     # Runs live Nym Mixnet + BSC Testnet 4-flow routing audit
npm start         # Launches Web Dashboard & /proof at http://127.0.0.1:3097
```
