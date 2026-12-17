# CloakAgent — Private Network Layer & Policy-Gated Execution Runtime for BNB Chain AI Agents

> **BNB Chain Privacy Hackathon — Nym Track (\$10,000)**  
> **CloakAgent v2.0** is a fail-closed BNB Chain agent runtime that routes **100% of its instrumented BNB Smart Chain RPC/API transport** through a live **3-hop Nym Mixnet (`@nymproject/mix-fetch@3.1.2` / `smolmix-wasm`)**, keeps private-key signing strictly local, enforces deterministic spending/contract policies, and emits an **EIP-191 signed, on-chain anchored Nym Routing Audit Report** verifiable in one command (`npm run verify`).

---

## Live Immutable Proof Bundle (1:1 Parity Across Render, GitHub, and BSC Testnet)
- **Live Web Dashboard:** `https://cloakagent-bnb.onrender.com`
- **Live `/proof` Routing Audit:** `https://cloakagent-bnb.onrender.com/proof`
- **Immutable Proof Artifact (live & repo):** [`proofs/routing-report-latest.json`](./proofs/routing-report-latest.json) (`https://cloakagent-bnb.onrender.com/proofs/routing-report-latest.json` & `/api/report`)
- **Generated At:** `2026-12-17T11:56:49.149Z` · **Unified Agent Signer:** `0x938cdF624C3e0A1Bf0406b01Ae4d90780b0833e4`
- **Canonical SHA-256 `reportHash`:** `0xece9e0418aeaa77921c4de732905085f9d02703edbf2a6f5ade4c07b909c9b3e`
- **Independent 1-Command Verification (`npm run verify`):** **4/4 PASS** (canonical SHA-256 preimage match, EIP-191 signature recovery, ledger-to-coverage count parity `18 === 18`, and live BSC Testnet RPC check `anchorTx.input === reportHash`).
- **On-Chain Proof Anchor TX (BSC Testnet, `tx.input === reportHash`):**  
  [`0x3a84a7ca559cc56c4686949e88c3c0b18630baa3b133e85d4255af539520cbbd`](https://testnet.bscscan.com/tx/0x3a84a7ca559cc56c4686949e88c3c0b18630baa3b133e85d4255af539520cbbd) (Block `148998145`, confirmed in `1,364 ms` via Nym Exit IP `156.244.31.202`)
- **Real Policy-Gated BNB DeFi Execution (`WBNB.deposit(0.001 tBNB)` on `0xae13...a7cd` via Nym Mixnet):**  
  [`0x21f69f2e9d711a05ff8c46fd8b64164be51710dd0b8f38194b08a0c2a382f99e`](https://testnet.bscscan.com/tx/0x21f69f2e9d711a05ff8c46fd8b64164be51710dd0b8f38194b08a0c2a382f99e) (Block `148998134`, broadcast `934 ms` / confirmed `3,997 ms`, verified state change: **`WBNB balance 0.001 → 0.002 WBNB`**, gas `27,938`)

---

## Verified Nym Routing & Latency Report (BSC Testnet `chainId 97`)
- **Source IP Comparison:** Direct Clearnet `212.47.128.243` (`287 ms`) → Nym Mixnet IPR Exit **`156.244.31.202`** (`6,324 ms` cold TLS) — **MASKED (PASS)**
- **Guarded Operational Flow Counts:** **`18` mixnet flows** (`100%` of guarded instrumented flows) · `8` pre-guard baseline measurements · `1` Sphinx WSS bootstrap exception · **`3/3` bypass injection vectors blocked fail-closed** (`globalThis.fetch`, loopback-substring spoof `https://api.ipify.org/?host=localhost`, and `node:https.get`).
- **Zero Third-Party Browser Requests:** Dashboard uses local system font stacks (zero external Google Fonts CDN calls).
- **Hosted Demo Safety:** Public `POST /api/audit/run` is disabled without `CLOAKAGENT_ADMIN_TOKEN` so hosted evidence remains immutable; `POST /api/policy/evaluate` is explicitly labeled as an interactive policy simulator.

| BNB Smart Chain Testnet Flow | Direct Clearnet | Nym Mixnet (3-Hop) | Overhead | Verified On-Chain Output |
|---|---:|---:|---:|---|
| 1. Network Sync (`eth_chainId` + `eth_blockNumber`) | 134 ms | 12,061 ms | +11,927 ms | `chainId=97`, `block=148998109` |
| 2. Treasury & Agent Balance (`eth_getBalance`) | 118 ms | 1,882 ms | +1,764 ms | `56,874.88 tBNB` |
| 3. BNB `Multicall3` DeFi Snapshot (`5 calls → 1 RTT`) | 121 ms | 1,988 ms | +1,867 ms | `WBNB (18 dec)` + `PancakeV2 Factory` |
| 4. Policy-Gated Local EIP-155 Sign + Gas Estimate | 136 ms | 2,443 ms | +2,307 ms | `gas=21566`, local signed raw tx |

---

## Honest Threat Model & Deployment Scope
- **Protected:**
  - Removes BNB Chain RPC provider direct visibility of the agent host source IP (replaced by Nym IPR exit IP).
  - Routes 100% of instrumented BNB Chain RPC/API flows inside the guarded JS runtime over 3-hop Nym Sphinx mixnet.
  - Blocks tested clearnet bypass vectors (`globalThis.fetch`, loopback-substring spoofing, `node:https.get`, and post-guard `directFetch()`) fail-closed.
  - Keeps private-key signing strictly inside local host memory (never exposed to RPC or Nym gateways).
- **Explicitly NOT Protected (Honest Scope):**
  - On-chain wallet addresses, transaction amounts, and calldata remain public on BNB Chain.
  - Broadcast-path attribution ("sent via Nym") is inherently self-attested at the chain level (corroborated here by consistent flow-ledger timestamps and exit-IP logs).
  - Does not claim protection against a global passive traffic-analysis adversary; Nym entry gateway observes the Sphinx-encrypted WSS bootstrap (`:9001`) and IPR exit observes the destination hostname (TLS remains E2E encrypted inside `smolmix-wasm`).
  - **Production Deployment Note:** The in-process JS runtime guard intercepts `fetch` + Node `http`/`https`. For full OS-level enforcement against raw native TCP/UDP/DNS sockets or child processes, pair CloakAgent with an OS network namespace (`netns`) or `iptables`/`nftables` egress allowlist permitting only the Nym entry gateway WebSocket.

---

## Quick Start & 1-Command Verification (Node.js 22+)
```bash
npm install
npm test                                 # 6/6 fail-closed security, prototype-guard & policy unit tests
npm run verify                           # 4/4 cryptographic + live BSC Testnet RPC proof verifier
npm run audit                            # Runs live Nym Mixnet + BSC Testnet 4-flow routing audit locally
node scripts/run-final-proof-bundle.mjs  # Reproduces audit + WBNB.deposit() + on-chain reportHash anchor
npm start                                # Launches Web Dashboard & /proof at http://127.0.0.1:3097
```
