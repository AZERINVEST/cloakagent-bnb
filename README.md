# CloakAgent — Private Network Layer & Policy-Gated Execution Runtime for BNB Chain AI Agents

> **BNB Chain Privacy Hackathon — Nym Track (\$10,000)**  
> **CloakAgent** is a fail-closed BNB Chain agent runtime that routes **100% of its instrumented BNB Smart Chain RPC/API transport** through a live **3-hop Nym Mixnet (`@nymproject/mix-fetch@3.1.2` / `smolmix-wasm`)**, keeps private-key signing strictly local, enforces deterministic spending/contract policies, and emits an **EIP-191 signed, on-chain anchored Nym Routing Audit Report**.

---

## Live Immutable Proof Bundle (1:1 Parity Across Render, GitHub, and BSC Testnet)
- **Live Web Dashboard:** `https://cloakagent-bnb.onrender.com`
- **Live `/proof` Routing Audit:** `https://cloakagent-bnb.onrender.com/proof`
- **Immutable Proof Artifact:** [`proofs/routing-report-latest.json`](./proofs/routing-report-latest.json)
- **Generated At:** `2026-12-17T11:42:23.194Z` · **Unified Agent Signer:** `0x938cdF624C3e0A1Bf0406b01Ae4d90780b0833e4`
- **Canonical SHA-256 `reportHash`:** `0xb578fb04df8b13f2ca4d05f46fd913adcf182610a6011846fae7c05f8665b9ef`
- **EIP-191 ECDSA Attestation:** Signed by `0x938cdF624C3e0A1Bf0406b01Ae4d90780b0833e4` (`attestation.eip191Signature`)
- **On-Chain Proof Anchor TX (BSC Testnet, `tx.input === reportHash`):**  
  [`0x8135d5c3cf300b5587e0a996691886758c2cde26ee4cb5fa02bbe72d2045d802`](https://testnet.bscscan.com/tx/0x8135d5c3cf300b5587e0a996691886758c2cde26ee4cb5fa02bbe72d2045d802) (Block `148996217`, confirmed in `2,845 ms` via Nym Exit IP `103.82.101.72`)
- **Real Policy-Gated BNB DeFi Execution (`WBNB.deposit(0.001 tBNB)` on `0xae13...a7cd` via Nym Mixnet):**  
  [`0x8135404809468d46de8ed8b362836a2ccc6ea8a6d7e5efeaf99fed3e37145235`](https://testnet.bscscan.com/tx/0x8135404809468d46de8ed8b362836a2ccc6ea8a6d7e5efeaf99fed3e37145235) (Block `148996211`, broadcast `853 ms` / confirmed `1,488 ms`, verified state change: **`WBNB balance 0 → 0.001 WBNB`**, gas `45,038`)

---

## Verified Nym Routing & Latency Report (BSC Testnet `chainId 97`)
- **Source IP Comparison:** Direct Clearnet `212.47.128.243` (`307 ms`) → Nym Mixnet IPR Exit **`103.82.101.72`** (`10,159 ms` cold TLS) — **MASKED (PASS)**
- **Guarded Operational Flow Counts:** **`15` mixnet flows** (`100%` of guarded instrumented flows) · `8` pre-guard baseline measurements · `1` Sphinx WSS bootstrap exception · **`3/3` bypass injection vectors blocked fail-closed** (`globalThis.fetch`, loopback-substring spoof `https://api.ipify.org/?host=localhost`, and `node:https.get`).
- **Zero Third-Party Browser Requests:** Dashboard uses local system font stacks (zero external Google Fonts CDN calls).
- **Hosted Demo Safety:** Public `POST /api/audit/run` is disabled without `CLOAKAGENT_ADMIN_TOKEN` so hosted evidence remains immutable; `POST /api/policy/evaluate` is explicitly labeled as an interactive policy simulator.

| BNB Smart Chain Testnet Flow | Direct Clearnet | Nym Mixnet (3-Hop) | Overhead | Verified On-Chain Output |
|---|---:|---:|---:|---|
| 1. Network Sync (`eth_chainId` + `eth_blockNumber`) | 216 ms | 8,921 ms | +8,705 ms | `chainId=97`, `block=148996189` |
| 2. Treasury & Agent Balance (`eth_getBalance`) | 115 ms | 1,538 ms | +1,423 ms | `56,874.87 tBNB` |
| 3. BNB `Multicall3` DeFi Snapshot (`5 calls → 1 RTT`) | 139 ms | 1,632 ms | +1,493 ms | `WBNB (18 dec)` + `PancakeV2 Factory` |
| 4. Policy-Gated Local EIP-155 Sign + Gas Estimate | 142 ms | 2,126 ms | +1,984 ms | `gas=21566`, local signed raw tx |

---

## Honest Threat Model & Scope Boundaries
- **Protected:**
  - Removes BNB Chain RPC provider direct visibility of the agent host source IP (replaced by Nym IPR exit IP).
  - Routes 100% of instrumented BNB Chain RPC/API flows inside the guarded JS runtime over 3-hop Nym Sphinx mixnet.
  - Blocks tested clearnet bypass vectors (`globalThis.fetch`, loopback-substring spoofing, `node:https.get`, and post-guard `directFetch()`) fail-closed.
  - Keeps private-key signing strictly inside local host memory (never exposed to RPC or Nym gateways).
- **Explicitly NOT Protected (Honest Scope):**
  - On-chain wallet addresses, transaction amounts, and calldata remain public on BNB Chain.
  - Does not claim protection against a global passive traffic-analysis adversary; Nym entry gateway observes the Sphinx-encrypted WSS bootstrap (`:9001`) and IPR exit observes the destination hostname (TLS remains E2E encrypted inside `smolmix-wasm`).
  - The in-process JS runtime guard intercepts `fetch` + Node `http`/`https`; OS-level firewall/netns egress controls are required to restrict raw native TCP/UDP/DNS sockets or child processes.

---

## Quick Start & Reproducibility (Node.js 22+)
```bash
npm install
npm test                              # 6/6 fail-closed security, prototype-guard & policy unit tests
npm run audit                         # Runs live Nym Mixnet + BSC Testnet 4-flow routing audit locally
node scripts/run-final-proof-bundle.mjs  # Reproduces audit + WBNB.deposit() + on-chain reportHash anchor
npm start                             # Launches Web Dashboard & /proof at http://127.0.0.1:3097
```
