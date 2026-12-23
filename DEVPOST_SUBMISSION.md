# Devpost Submission Copy — SentinelMesh (Zyrelyx Global AI Hackathon 2026)

## Project Name
**SentinelMesh**

## Live Deployed URL & Public GitHub Repo
- **Live Demo (Zero-Auth, Instant Run)**: `https://ashurahen123.github.io/sentinel-mesh/`
- **Public GitHub Repo (MIT License)**: `https://github.com/ashurahen123/sentinel-mesh`

## Tagline (<= 120 chars)
Autonomous 5-agent DAG orchestrator for live production audits, circuit-breaker patch synthesis & anti-hallucination SARIF gates.

## Built With
`TypeScript`, `React 19`, `Tailwind CSS v4`, `Node.js`, `Express 5`, `Server-Sent Events (SSE)`, `Vitest`, `SARIF 2.1.0`, `OpenAI API`, `Gemini API`, `Render`

---

## Inspiration
Engineering teams increasingly want autonomous AI agents in their pre-deploy and incident-response workflows, yet real-world production teams refuse to trust brittle single-prompt wrappers. Why? Because naive wrappers hallucinate vulnerabilities, silently break when upstream LLM APIs hit `HTTP 429` rate limits or timeouts, lack SSRF boundaries when probing live targets, and produce unverified code advice that cannot plug into CI/CD pipelines.

We built **SentinelMesh** to prove what production-ready multi-agent engineering looks like: specialized autonomous agents connected in a real execution DAG, backed by deterministic tools, explicit circuit-breaker fallback guardrails, and an independent verification agent that rejects hallucinated citations before a single patch reaches a developer.

## What It Does
SentinelMesh orchestrates **5 specialized agents** in real time over Server-Sent Events (SSE):
1. **PlannerAgent**: Classifies targets (Live Public URLs, Code/Dockerfile/Nginx pre-deploy snippets, or Enterprise Incident Scenarios), enforces DNS + CIDR SSRF boundaries, and assigns per-node timeout/retry budgets.
2. **ReconAgent**: Performs real SSRF-hardened HTTP/HTTPS network probing — measuring TTFB latency, redirects, security headers, cookie hardening flags, TLS state, and DOM/accessibility metrics with automatic retry on transient socket jitter.
3. **SecurityAgent**: Runs deterministic secret redaction scanning (Stripe, AWS, GitHub, OpenAI, PEM keys), OWASP header & CORS flaw analysis, SQL injection & DOM XSS detection, and container/Nginx hardening checks with CVSS severity estimates and CWE tags.
4. **ArchitectAgent**: Synthesizes prioritized unified Git diffs (`---` / `+++`) using optional BYOK/Env LLMs (OpenAI or Gemini) protected by an explicit **Retry + Timeout + Circuit Breaker (`CLOSED` → `HALF_OPEN` → `OPEN`)** that automatically fails over to a verified deterministic patch engine on `HTTP 429` or timeout.
5. **VerifierAgent**: Independently cross-checks every patch against raw tool findings, strips hallucinated citations, blocks secret leaks or regressive CORS inside diffs, computes **Before → After Posture Score uplift**, and exports CI-ready **SARIF 2.1.0** and **Markdown** reports.

## How We Built It
- **Orchestration Core (`server/orchestrator/dagEngine.ts`)**: Custom TypeScript DAG runtime with `AbortController` per-agent deadlines, exponential backoff retries, stateful `CircuitBreaker`, and structured SSE telemetry streaming.
- **Hybrid Resilience & Chaos Testing**: Built an interactive **Chaos Fault Injection** bar directly into Mission Control (`Inject LLM HTTP 429`, `Inject LLM Timeout`, `Inject Edge Socket Jitter`) so judges can verify live failover behavior in one click.
- **Zero-Auth Instant Deployment**: Unified TypeScript monorepo serving both the Express 5 SSE API and React 19 + Tailwind v4 SVG DAG dashboard from a single Render blueprint (`render.yaml`).

## Challenges We Ran Into
- Designing strict SSRF protection that validates both URL hostnames and resolved DNS records without breaking legitimate public targets.
- Ensuring the anti-hallucination verifier catches poisoned/ungrounded LLM diffs (bad finding IDs, accidentally echoed credentials, or broken diff headers) while maintaining deterministic testability across both live LLM and fallback modes.

## Accomplishments That We're Proud Of
- Zero-mock live tool execution: judges can test any public URL (e.g. `https://example.com`), trigger live SSRF blocking (`http://127.0.0.1:8080`), or run a 1-click **Chaos Test (LLM 429)** and watch the live SVG DAG recover with 100% uptime.
- 5/5 automated Vitest guardrail tests covering SSRF defense, secret redaction, circuit-breaker failover, socket jitter retry, and anti-hallucination rejection.
- Native **SARIF 2.1.0** export compatible with GitHub Code Scanning.

## What's Next for SentinelMesh
- GitHub App webhook integration for automated PR comment diff gates and one-click patch commit suggestions.
- Multi-region edge probes for global TTFB p95/p99 latency anomaly detection and Kubernetes manifest admission hooks.

---

## 2.5-Minute English Demo Video Script (Voiceover + Screen Actions)
1. **[0:00–0:25] Hook & Architecture**: Open live deployed SentinelMesh URL. Point at the 5-Agent SVG DAG (`Planner → Recon & Security → Architect → Verifier`). Explain why prompt wrappers fail in production and how SentinelMesh uses real tools, circuit breakers, and an anti-hallucination verifier.
2. **[0:25–0:55] Live Public URL Probe + SSRF Guardrail**: Switch to **Live Public URL Probe**, click `Test SSRF Block` (`http://127.0.0.1:8080`) → show instant red SSRF guardrail block. Then click `example.com` → click **Run Autonomous Audit** → show live HTTP status, TTFB latency, real response headers, and verified findings.
3. **[0:55–1:40] Chaos Engineering Failover Demo (Killer Judge Moment!)**: Click the orange **Chaos Test (Inject LLM 429)** button in the top header. Watch `ArchitectAgent` turn amber (`RETRYING`), trip `CB:OPEN`, turn orange (`FALLBACK OK`), and watch `VerifierAgent` still pass `0` hallucination flags and lift Posture Score from `14 → 94 (+80)` with verified unified Git diffs! Switch to **SSE Execution Trace** to show the exact retry & circuit-breaker log events.
4. **[1:40–2:15] Auto-Remediation Diffs & SARIF 2.1.0 Export**: Open **Auto-Remediation Diffs** tab (show SQL parameterization, secret env migration, strict CSP/CORS diff + Copy Diff button), switch to **Verifier Gate & SARIF** (show 6/6 green policy checks), and click **Export SARIF 2.1** + **Export MD**.
5. **[2:15–2:30] Code & Tests Closing**: Briefly flash `npm test` (5/5 passing guardrail & chaos tests) and public GitHub repo + Render live URL.
