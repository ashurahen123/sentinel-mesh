---
title: SentinelMesh
emoji: 🛡️
colorFrom: blue
colorTo: green
sdk: docker
app_port: 7860
pinned: false
license: mit
short_description: Autonomous 5-agent DAG audit & guardrailed remediation
---

# SentinelMesh — Autonomous Multi-Agent Production Audit & Guardrailed Remediation Orchestrator

> **Live Public Demo**: https://ashurahen123.github.io/sentinel-mesh/  
> **Built for the Zyrelyx Global AI Hackathon 2026** — An autonomous 5-agent DAG orchestration runtime that probes live web surfaces and pre-deploy artifacts, synthesizes verified unified remediation diffs with circuit-breaker failover, and enforces an independent anti-hallucination SARIF 2.1.0 security gate.

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](./LICENSE)
[![Node](https://img.shields.io/badge/Node.js-20%2B-339933.svg)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.8-3178C6.svg)](https://www.typescriptlang.org/)

---

## Why SentinelMesh Is Not a Prompt Wrapper

Most AI "audit" demos stuff raw text into a single LLM prompt and print unverified prose. **SentinelMesh** is a production-grade autonomous multi-agent system engineered around **deterministic tool execution, explicit fault-tolerance guardrails, and verifiable evidence grounding**:

1. **Real 5-Agent Execution DAG with Live SSE Telemetry**:
   - **`PlannerAgent`**: Classifies target scope, enforces DNS + CIDR **SSRF boundary guards** (blocking `localhost`, `127.0.0.1`, RFC1918 private networks, IPv6 loopback, and cloud metadata endpoints like `169.254.169.254`), and assigns per-agent timeout & retry budgets.
   - **`ReconAgent`**: Executes live SSRF-hardened HTTP/HTTPS probing (measuring real TTFB latency, redirect chains, security headers, cookie flags, TLS status, and HTML DOM/SEO/a11y metrics) with exponential backoff retry on transient socket jitter.
   - **`SecurityAgent`**: Performs deterministic secret scanning (Stripe, AWS, GitHub, OpenAI, PEM private keys — strictly redacted in output), OWASP header & CORS misconfiguration analysis, SQL injection & DOM XSS sink detection, and Docker/Nginx pre-deploy checks with CVSS estimates and CWE references.
   - **`ArchitectAgent`**: Hybrid LLM synthesizer (optional BYOK OpenAI / Gemini or server env keys) wrapped inside a **Timeout + Retry + Circuit-Breaker (`CLOSED` → `HALF_OPEN` → `OPEN`)** that automatically fails over to a verified deterministic unified-diff patch engine when rate-limited (`HTTP 429`), timed out, or unconfigured.
   - **`VerifierAgent`**: Independently audits every generated patch against raw `ReconAgent` and `SecurityAgent` findings — stripping ungrounded/hallucinated finding citations, rejecting diffs that leak secrets or reintroduce wildcard CORS, validating unified diff syntax, computing **Before → After Posture Score uplift**, and generating standard **SARIF 2.1.0** + **Markdown** CI reports.

2. **Interactive Chaos Fault-Injection (Judge-Testable Resilience)**:
   - Built-in chaos controls let you inject `LLM HTTP 429 Rate Limit`, `LLM Timeout`, or `Edge Socket Jitter` live in the UI and watch the DAG retry, trip the circuit breaker, switch to verified deterministic fallback, and complete with **zero pipeline downtime**.

---

## Architecture Diagram

```mermaid
flowchart LR
    UI["Mission Control UI (React 19 + Live SVG DAG + SSE Stream)"] -->|POST /api/audit/stream| API["Express 5 SSE Orchestrator"]
    API --> P["1. PlannerAgent (SSRF Guard + DAG Budgets)"]
    P --> R["2. ReconAgent (Live HTTP/TLS/DOM Probe + Retry)"]
    P --> S["3. SecurityAgent (Secrets / OWASP / AST Scanner)"]
    R --> A["4. ArchitectAgent (Hybrid LLM + Circuit Breaker)"]
    S --> A
    A -->|"CLOSED (Healthy)"| LLM["BYOK / Env LLM (Strict JSON Schema)"]
    A -->|"OPEN (429 / Timeout / Zero-Key)"| FB["Deterministic Unified-Diff Policy Engine"]
    LLM --> V["5. VerifierAgent (Anti-Hallucination & SARIF 2.1.0 Gate)"]
    FB --> V
    S -->|"Raw Ground-Truth Evidence"| V
    V -->|SSE Trace + Final Audit JSON| UI
```

---

## Quick Start (Local Development)

```bash
npm install
npm run dev
```
- Frontend Mission Control: `http://127.0.0.1:5174`
- Orchestrator API + SSE Engine: `http://127.0.0.1:8787`

### Production Build & Single-Process Server (Render-Ready)

```bash
npm run build
npm start
```
The production Express server automatically serves both `/api/*` and the compiled Vite frontend from `dist/` on `$PORT` (default `8787`, Render `10000`).

### Run Automated Guardrail & Chaos Test Suite

```bash
npm test
```
Tests verify:
- SSRF blocking across `127.0.0.1`, `localhost`, `169.254.169.254`, `10.0.0.15`, `192.168.1.1`, `[::1]`, `metadata.google.internal`
- Secret redaction, SQL injection, wildcard CORS + credentials detection & verified patch score uplift
- Circuit-breaker transition (`CLOSED` → `HALF_OPEN` → `OPEN`) and deterministic fallback under injected `HTTP 429`
- Auto-recovery from transient network jitter in `ReconAgent`
- `VerifierAgent` rejection of hallucinated finding IDs and raw secret leaks inside diffs

---

## One-Click Deployment on Render

This repository ships with [`render.yaml`](./render.yaml):
1. Push repository to GitHub (public, MIT licensed).
2. In Render Dashboard → **New +** → **Blueprint** → select this repository.
3. Optional: set `OPENAI_API_KEY` or `GEMINI_API_KEY` in Render Environment Variables (works 100% zero-config even without keys via verified deterministic synthesis + BYOK drawer in the UI).

---

## API Reference

| Method | Endpoint | Description |
| --- | --- | --- |
| `GET` | `/api/health` | Health check & LLM/run store telemetry |
| `GET` | `/api/scenarios` | Built-in enterprise incident scenarios |
| `POST` | `/api/audit/stream` | Real-time SSE streaming 5-agent DAG audit |
| `POST` | `/api/audit/run` | Synchronous JSON audit for CI/CD gates |
| `GET` | `/api/runs` | Recent audit history summaries |
| `GET` | `/api/runs/:runId` | Full audit payload including SARIF 2.1.0 report |

## License

MIT — see [LICENSE](./LICENSE).
