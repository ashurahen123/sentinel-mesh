import type {
  AuditRequest,
  Finding,
  ReconTelemetry,
  RemediationPatch,
} from '../../shared/types.js';

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(resolve, ms);
    signal?.addEventListener('abort', () => {
      clearTimeout(t);
      reject(new Error('Aborted during sleep'));
    });
  });
}

export function buildDeterministicPatches(
  req: AuditRequest,
  recon: ReconTelemetry,
  findings: Finding[]
): RemediationPatch[] {
  const patches: RemediationPatch[] = [];
  let pIdx = 0;
  const add = (patch: Omit<RemediationPatch, 'id' | 'engine'>) => {
    pIdx += 1;
    patches.push({
      id: `P-${String(pIdx).padStart(3, '0')}`,
      engine: 'deterministic-fallback',
      ...patch,
    });
  };

  const secretFindings = findings.filter((f) => f.category === 'SECRETS');
  if (secretFindings.length > 0) {
    add({
      findingIds: secretFindings.map((f) => f.id),
      title: 'Rotate Leaked Credentials & Migrate to Runtime Environment Secrets',
      targetFile: req.filename || 'server/config/secrets.ts',
      priority: 'P0',
      effortMinutes: 15,
      rationale: 'Eliminates hardcoded API keys from source code and enforces startup validation via secret manager / environment variables.',
      unifiedDiff: `--- a/server/config/secrets.ts
+++ b/server/config/secrets.ts
@@ -1,4 +1,11 @@
-const STRIPE_KEY = "sk_live_***REDACTED***";
-const AWS_ACCESS_KEY_ID = "AKIA***REDACTED***";
+function requireEnv(name: string): string {
+  const value = process.env[name];
+  if (!value) {
+    throw new Error(\`Missing required secret environment variable: \${name}\`);
+  }
+  return value;
+}
+
+export const STRIPE_KEY = requireEnv('STRIPE_SECRET_KEY');
+export const AWS_KEY_ID = requireEnv('AWS_ACCESS_KEY_ID');`,
    });
  }

  const sqlOrXss = findings.filter((f) => f.cwe === 'CWE-89' || f.cwe === 'CWE-79');
  if (sqlOrXss.length > 0) {
    add({
      findingIds: sqlOrXss.map((f) => f.id),
      title: 'Parameterize SQL Queries & Replace Unsafe DOM/eval Sinks',
      targetFile: req.filename || 'server/checkout-gateway.ts',
      priority: 'P0',
      effortMinutes: 25,
      rationale: 'Replaces raw SQL string concatenation with bound parameters and neutralizes dynamic script/HTML execution.',
      unifiedDiff: `--- a/server/checkout-gateway.ts
+++ b/server/checkout-gateway.ts
@@ -12,9 +12,11 @@
 app.get('/api/v2/orders', async (req, res) => {
-  const userId = req.query.userId;
-  const rows = await db.query("SELECT * FROM orders WHERE user_id = '" + userId + "'");
+  const userId = String(req.query.userId || '').trim();
+  if (!/^[a-zA-Z0-9_-]{4,64}$/.test(userId)) {
+    return res.status(400).json({ error: 'Invalid userId format' });
+  }
+  const rows = await db.query('SELECT id, total, status FROM orders WHERE user_id = $1', [userId]);
   res.json({ rows });
 });
@@ -20,4 +22,4 @@
-  const html = \`<div>\${req.body.bannerHtml}</div>\`;
-  document.getElementById('promo')!.innerHTML = html;
+  const safeText = String(req.body.bannerText ?? '').slice(0, 240);
+  document.getElementById('promo')!.textContent = safeText;`,
    });
  }

  const dockerFindings = findings.filter((f) => f.cwe === 'CWE-250' || f.cwe === 'CWE-489' || f.cwe === 'CWE-829');
  if (dockerFindings.length > 0) {
    add({
      findingIds: dockerFindings.map((f) => f.id),
      title: 'Harden Production Dockerfile (Pinned Base, Non-Root User, Disable Remote Debugger)',
      targetFile: 'Dockerfile',
      priority: 'P0',
      effortMinutes: 20,
      rationale: 'Pins Node 22 slim image, removes exposed V8 inspector port 9229, drops root privileges, and enforces production mode.',
      unifiedDiff: `--- a/Dockerfile
+++ b/Dockerfile
@@ -1,8 +1,11 @@
-FROM node:latest
+FROM node:22.14.0-slim
 WORKDIR /app
-COPY . .
-RUN npm install
-ENV AWS_ACCESS_KEY_ID=AKIA***REDACTED***
-ENV NODE_ENV=development
-EXPOSE 3000 9229
-CMD ["node", "--inspect=0.0.0.0:9229", "server.js"]
+COPY package*.json ./
+RUN npm ci --omit=dev
+COPY --chown=node:node . .
+ENV NODE_ENV=production
+USER node
+EXPOSE 3000
+HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:3000/health').then(r=>process.exit(r.ok?0:1))"
+CMD ["node", "server.js"]`,
    });
  }

  const headerAndCorsFindings = findings.filter(
    (f) =>
      f.cwe === 'CWE-942' ||
      f.cwe === 'CWE-693' ||
      f.cwe === 'CWE-319' ||
      f.cwe === 'CWE-16' ||
      f.cwe === 'CWE-1021' ||
      f.cwe === 'CWE-200' ||
      f.cwe === 'CWE-614'
  );
  if (headerAndCorsFindings.length > 0) {
    add({
      findingIds: headerAndCorsFindings.map((f) => f.id),
      title: 'Enforce Strict Security Headers, Allowlisted CORS & Hardened Cookies',
      targetFile: 'server/middleware/securityHeaders.ts',
      priority: headerAndCorsFindings.some((f) => f.severity === 'CRITICAL') ? 'P0' : 'P1',
      effortMinutes: 20,
      rationale: 'Enforces strict CSP, HSTS preload, clickjacking defense, explicit CORS origin allowlist, and HttpOnly/Secure/SameSite cookies.',
      unifiedDiff: `--- a/server/middleware/securityHeaders.ts
+++ b/server/middleware/securityHeaders.ts
@@ -1,6 +1,22 @@
-res.setHeader('Access-Control-Allow-Origin', '*');
-res.setHeader('Access-Control-Allow-Credentials', 'true');
+const ALLOWED_ORIGINS = new Set(['https://app.example.com', 'https://checkout.example.com']);
+
+export function applySecurityHeaders(req, res, next) {
+  const origin = req.headers.origin;
+  if (origin && ALLOWED_ORIGINS.has(origin)) {
+    res.setHeader('Access-Control-Allow-Origin', origin);
+    res.setHeader('Access-Control-Allow-Credentials', 'true');
+    res.setHeader('Vary', 'Origin');
+  }
+  res.removeHeader('X-Powered-By');
+  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests");
+  res.setHeader('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
+  res.setHeader('X-Content-Type-Options', 'nosniff');
+  res.setHeader('X-Frame-Options', 'DENY');
+  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
+  next();
+}
+// Cookie hardening: res.cookie('session_id', token, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' });`,
    });
  }

  const supplyChainFindings = findings.filter((f) => f.category === 'SUPPLY_CHAIN');
  if (supplyChainFindings.length > 0) {
    const repoName = recon.githubRepo?.fullName || 'repository';
    add({
      findingIds: supplyChainFindings.map((f) => f.id),
      title: `Harden Supply-Chain Governance for ${repoName} (SECURITY.md + Dependabot)`,
      targetFile: '.github/dependabot.yml + SECURITY.md',
      priority: supplyChainFindings.some((f) => f.severity === 'HIGH') ? 'P0' : 'P1',
      effortMinutes: 10,
      rationale: 'Adds automated weekly dependency CVE PRs via Dependabot and establishes a clear vulnerability disclosure policy.',
      unifiedDiff: `--- /dev/null
+++ b/.github/dependabot.yml
@@ -0,0 +1,11 @@
+version: 2
+updates:
+  - package-ecosystem: "npm"
+    directory: "/"
+    schedule:
+      interval: "weekly"
+    open-pull-requests-limit: 10
+--- /dev/null
+++ b/SECURITY.md
@@ -0,0 +1,6 @@
+# Security Policy
+## Reporting a Vulnerability
+Please report suspected vulnerabilities privately via GitHub Security Advisories rather than opening public issues.
+We acknowledge reports within 48 hours and release verified patches with CVE advisories.`,
    });
  }

  const perfOrDom = findings.filter((f) => f.category === 'PERFORMANCE' || f.category === 'SEO_A11Y');
  if (perfOrDom.length > 0) {
    add({
      findingIds: perfOrDom.map((f) => f.id),
      title: 'Optimize Edge Caching, Mobile Viewport & WCAG Accessibility Metadata',
      targetFile: 'web/index.html + edge-cache.conf',
      priority: 'P1',
      effortMinutes: 15,
      rationale: `Cuts elevated TTFB (${recon.ttfbMs}ms) with stale-while-revalidate edge caching and resolves responsive/WCAG gaps.`,
      unifiedDiff: `--- a/web/index.html
+++ b/web/index.html
@@ -1,6 +1,9 @@
 <head>
+  <meta charset="UTF-8" />
+  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
+  <meta name="description" content="Fast, hardened production web surface." />
+  <title>Production Service — Verified Edge</title>
-  <script src="/heavy-analytics.js"></script>
+  <script src="/heavy-analytics.js" defer></script>
 </head>
--- a/nginx/site-edge.conf
+++ b/nginx/site-edge.conf
@@ -1,3 +1,6 @@
-server_tokens on;
+server_tokens off;
+add_header Cache-Control "public, max-age=300, stale-while-revalidate=600";
+gzip on;`,
    });
  }

  if (patches.length === 0) {
    add({
      findingIds: findings.slice(0, 1).map((f) => f.id),
      title: 'Maintain Hardened Baseline & Add Continuous CI Audit Gate',
      targetFile: '.github/workflows/sentinel-gate.yml',
      priority: 'P2',
      effortMinutes: 10,
      rationale: 'Target passed primary security checks; lock in baseline via continuous CI regression verification.',
      unifiedDiff: `--- /dev/null
+++ b/.github/workflows/sentinel-gate.yml
@@ -0,0 +1,8 @@
+name: SentinelMesh Production Gate
+on: [push, pull_request]
+jobs:
+  audit:
+    runs-on: ubuntu-latest
+    steps:
+      - uses: actions/checkout@v4
+      - run: npm test`,
    });
  }

  return patches;
}

async function callOpenAiCompatible(
  apiKey: string,
  baseUrl: string,
  model: string,
  recon: ReconTelemetry,
  findings: Finding[],
  signal: AbortSignal
): Promise<RemediationPatch[]> {
  const prompt = [
    'You are ArchitectAgent in SentinelMesh. Return STRICT JSON ONLY: {"patches": [...]}.',
    'Each patch object must have: findingIds (string[] from provided IDs ONLY), title, targetFile, priority ("P0"|"P1"|"P2"), effortMinutes (number), rationale, unifiedDiff (valid unified diff starting with --- and +++).',
    'Never invent findingIds. Never include real secrets or wildcard CORS with credentials in diffs.',
    `Target: ${recon.target} | TTFB: ${recon.ttfbMs}ms`,
    `Findings JSON:\n${JSON.stringify(findings.map((f) => ({ id: f.id, severity: f.severity, title: f.title, location: f.location, evidence: f.evidence })))}`,
  ].join('\n');

  const res = await fetch(`${baseUrl.replace(/\/$/, '')}/chat/completions`, {
    method: 'POST',
    signal,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${apiKey}`,
    },
    body: JSON.stringify({
      model,
      temperature: 0.1,
      response_format: { type: 'json_object' },
      messages: [
        { role: 'system', content: 'Return strict valid JSON matching the requested schema.' },
        { role: 'user', content: prompt },
      ],
    }),
  });

  if (!res.ok) {
    throw new Error(`LLM HTTP ${res.status}: ${(await res.text()).slice(0, 140)}`);
  }

  const body = (await res.json()) as {
    choices?: Array<{ message?: { content?: string } }>;
  };
  const raw = body.choices?.[0]?.message?.content || '';
  const parsed = JSON.parse(raw) as { patches?: Array<Record<string, unknown>> };
  if (!Array.isArray(parsed.patches) || parsed.patches.length === 0) {
    throw new Error('LLM returned empty or non-conforming patches array');
  }

  return parsed.patches.map((p, idx) => ({
    id: `P-${String(idx + 1).padStart(3, '0')}`,
    findingIds: Array.isArray(p.findingIds) ? p.findingIds.map(String) : [],
    title: String(p.title || 'Hardening Remediation Patch'),
    targetFile: String(p.targetFile || 'app.config'),
    priority: p.priority === 'P0' || p.priority === 'P1' ? p.priority : 'P2',
    effortMinutes: Math.max(5, Number(p.effortMinutes) || 15),
    rationale: String(p.rationale || 'Generated from verified findings.'),
    unifiedDiff: String(p.unifiedDiff || ''),
    engine: 'llm',
  }));
}

async function callGemini(
  apiKey: string,
  model: string,
  recon: ReconTelemetry,
  findings: Finding[],
  signal: AbortSignal
): Promise<RemediationPatch[]> {
  const prompt = [
    'Return STRICT JSON ONLY: {"patches":[{"findingIds":["F-001"],"title":"...","targetFile":"...","priority":"P0","effortMinutes":15,"rationale":"...","unifiedDiff":"--- a/...\\n+++ b/...\\n@@ -1 +1 @@\\n..."}]}.',
    'ONLY cite findingIds from the list below. Never include real secret values or wildcard CORS with credentials.',
    `Target: ${recon.target}`,
    JSON.stringify(findings.map((f) => ({ id: f.id, severity: f.severity, title: f.title, evidence: f.evidence }))),
  ].join('\n');

  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  const res = await fetch(url, {
    method: 'POST',
    signal,
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      contents: [{ role: 'user', parts: [{ text: prompt }] }],
      generationConfig: { responseMimeType: 'application/json', temperature: 0.1 },
    }),
  });

  if (!res.ok) {
    throw new Error(`Gemini HTTP ${res.status}: ${(await res.text()).slice(0, 140)}`);
  }
  const body = (await res.json()) as {
    candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
  };
  const raw = body.candidates?.[0]?.content?.parts?.[0]?.text || '';
  const parsed = JSON.parse(raw) as { patches?: Array<Record<string, unknown>> };
  if (!Array.isArray(parsed.patches) || parsed.patches.length === 0) {
    throw new Error('Gemini returned empty or invalid JSON schema');
  }
  return parsed.patches.map((p, idx) => ({
    id: `P-${String(idx + 1).padStart(3, '0')}`,
    findingIds: Array.isArray(p.findingIds) ? p.findingIds.map(String) : [],
    title: String(p.title || 'Hardening Remediation Patch'),
    targetFile: String(p.targetFile || 'app.config'),
    priority: p.priority === 'P0' || p.priority === 'P1' ? p.priority : 'P2',
    effortMinutes: Math.max(5, Number(p.effortMinutes) || 15),
    rationale: String(p.rationale || 'Generated from verified findings.'),
    unifiedDiff: String(p.unifiedDiff || ''),
    engine: 'llm',
  }));
}

export async function runArchitectAgent(
  req: AuditRequest,
  recon: ReconTelemetry,
  findings: Finding[],
  signal: AbortSignal
): Promise<RemediationPatch[]> {
  // Interactive Chaos / Fault-Injection Hooks for Judge Reliability Testing
  if (req.faultInjection === 'llm_429') {
    await sleep(60, signal);
    throw new Error('HTTP 429 Too Many Requests: Upstream LLM rate-limit quota exhausted (injected chaos fault)');
  }
  if (req.faultInjection === 'llm_timeout') {
    await sleep(15_000, signal);
  }

  const env = typeof process !== 'undefined' && process.env ? process.env : ({} as Record<string, string | undefined>);
  const provider = req.llm?.provider || 'auto';
  const openaiKey = (provider === 'openai' || provider === 'auto' ? req.llm?.apiKey : undefined) || env.OPENAI_API_KEY;
  const geminiKey = (provider === 'gemini' || provider === 'auto' ? req.llm?.apiKey : undefined) || env.GEMINI_API_KEY;

  if (provider === 'openai' && openaiKey) {
    return callOpenAiCompatible(
      openaiKey,
      req.llm?.baseUrl || 'https://api.openai.com/v1',
      req.llm?.model || 'gpt-4o-mini',
      recon,
      findings,
      signal
    );
  }

  if (provider === 'gemini' && geminiKey) {
    return callGemini(geminiKey, req.llm?.model || 'gemini-2.5-flash', recon, findings, signal);
  }

  if (provider === 'auto') {
    if (env.OPENAI_API_KEY) {
      return callOpenAiCompatible(
        env.OPENAI_API_KEY,
        req.llm?.baseUrl || 'https://api.openai.com/v1',
        req.llm?.model || 'gpt-4o-mini',
        recon,
        findings,
        signal
      );
    }
    if (env.GEMINI_API_KEY) {
      return callGemini(
        env.GEMINI_API_KEY,
        req.llm?.model || 'gemini-2.5-flash',
        recon,
        findings,
        signal
      );
    }
  }

  return buildDeterministicPatches(req, recon, findings);
}
