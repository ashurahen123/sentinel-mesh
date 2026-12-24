import { useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  Flame,
  GitBranch,
  Globe,
  History,
  Play,
  Settings2,
  ShieldCheck,
  Sparkles,
  TerminalSquare,
  Zap,
} from 'lucide-react';
import type {
  AgentId,
  AgentNodeTelemetry,
  AuditMode,
  AuditRequest,
  AuditRunResult,
  EnterpriseScenario,
  FaultInjectionMode,
  LlmConfigInput,
  SandboxReauditResult,
  TraceEvent,
} from '../shared/types.js';
import { runSandboxPatchReaudit } from '../server/agents/sandboxReaudit.js';
import { ENTERPRISE_SCENARIOS } from '../server/scenarios.js';
import { DagGraph } from './components/DagGraph.tsx';
import { EvidencePanel } from './components/EvidencePanel.tsx';
import { runBrowserAuditPipeline } from './engine/browserRuntime.ts';

function makeIdleNodes(): Record<AgentId, AgentNodeTelemetry> {
  return {
    planner: { id: 'planner', label: 'PlannerAgent', role: 'DAG Router & SSRF Scope Guard', status: 'idle', attempts: 0, maxRetries: 0, latencyMs: 0, circuitState: 'CLOSED' },
    recon: { id: 'recon', label: 'ReconAgent', role: 'GitHub / HTTP / DOM Probe', status: 'idle', attempts: 0, maxRetries: 1, latencyMs: 0, circuitState: 'CLOSED' },
    security: { id: 'security', label: 'SecurityAgent', role: 'Secrets, OWASP & Supply-Chain', status: 'idle', attempts: 0, maxRetries: 1, latencyMs: 0, circuitState: 'CLOSED' },
    architect: { id: 'architect', label: 'ArchitectAgent', role: 'Hybrid LLM + Policy Patch Synthesizer', status: 'idle', attempts: 0, maxRetries: 2, latencyMs: 0, circuitState: 'CLOSED' },
    verifier: { id: 'verifier', label: 'VerifierAgent', role: 'Anti-Hallucination & SARIF Gate', status: 'idle', attempts: 0, maxRetries: 0, latencyMs: 0, circuitState: 'CLOSED' },
  };
}

interface RunSummary {
  runId: string;
  createdAt: string;
  mode: AuditMode;
  targetLabel: string;
  faultInjection: FaultInjectionMode;
  totalDurationMs: number;
  gateStatus: 'PASS' | 'WARN' | 'FAIL';
  beforeScore: number;
  afterScore: number;
  findingCount: number;
  patchCount: number;
}

const SAMPLE_STRIPE_TOKEN = ['sk', 'live', '51TestExampleKey9876543210abcdef'].join('_');
const DEFAULT_CODE_SNIPPET = `import express from 'express';
const app = express();
const STRIPE_KEY = "${SAMPLE_STRIPE_TOKEN}";

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

app.get('/orders', async (req, res) => {
  const rows = await db.query("SELECT * FROM orders WHERE email = '" + req.query.email + "'");
  res.json(rows);
});`;

export default function App() {
  const [mode, setMode] = useState<AuditMode>('github');
  const [githubRepo, setGithubRepo] = useState('ashurahen123/sentinel-mesh');
  const [scenarios, setScenarios] = useState<EnterpriseScenario[]>(ENTERPRISE_SCENARIOS);
  const [backendAvailable, setBackendAvailable] = useState<boolean>(false);
  const [scenarioId, setScenarioId] = useState('checkout-api-regression');
  const [targetUrl, setTargetUrl] = useState('https://example.com');
  const [filename, setFilename] = useState('server/api-gateway.ts');
  const [codeSnippet, setCodeSnippet] = useState(DEFAULT_CODE_SNIPPET);
  const [faultInjection, setFaultInjection] = useState<FaultInjectionMode>('none');
  const [showLlmDrawer, setShowLlmDrawer] = useState(false);
  const [llmConfig, setLlmConfig] = useState<LlmConfigInput>({
    provider: 'auto',
    apiKey: '',
    model: 'gpt-4o-mini',
  });

  const [isRunning, setIsRunning] = useState(false);
  const [isReauditing, setIsReauditing] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [nodes, setNodes] = useState<Record<AgentId, AgentNodeTelemetry>>(makeIdleNodes);
  const [liveTrace, setLiveTrace] = useState<TraceEvent[]>([]);
  const [result, setResult] = useState<AuditRunResult | null>(null);
  const [reauditResult, setReauditResult] = useState<SandboxReauditResult | null>(null);
  const [history, setHistory] = useState<RunSummary[]>([]);
  const [localRunStore, setLocalRunStore] = useState<Record<string, AuditRunResult>>({});

  const refreshHistory = async () => {
    if (!backendAvailable) return;
    try {
      const res = await fetch('/api/runs');
      if (res.ok) {
        const data = (await res.json()) as { runs: RunSummary[] };
        setHistory(data.runs || []);
      }
    } catch {
      // ignore transient poll errors
    }
  };

  useEffect(() => {
    // Avoid noisy 404 console errors when hosted statically on GitHub Pages
    const host = window.location.hostname;
    if (host.endsWith('github.io')) {
      setBackendAvailable(false);
      return;
    }
    fetch('/api/health')
      .then((r) => {
        const ct = r.headers.get('content-type') || '';
        if (r.ok && ct.includes('application/json')) {
          setBackendAvailable(true);
          return fetch('/api/scenarios')
            .then((sr) => sr.json())
            .then((d: { scenarios?: EnterpriseScenario[] }) => {
              if (d.scenarios?.length) setScenarios(d.scenarios);
            })
            .then(() => fetch('/api/runs'))
            .then((rr) => (rr.ok ? rr.json() : { runs: [] }))
            .then((rd: { runs?: RunSummary[] }) => {
              if (rd.runs?.length) setHistory(rd.runs);
            });
        }
        return undefined;
      })
      .catch(() => {
        setBackendAvailable(false);
      });
  }, []);

  const applyTraceToNodes = (evt: TraceEvent) => {
    if (!evt.agentId) return;
    const aid = evt.agentId;
    setNodes((prev) => {
      const cur = prev[aid];
      if (!cur) return prev;
      const next = { ...cur };
      if (evt.type === 'agent_started') {
        next.status = 'running';
        next.attempts = 1;
      } else if (evt.type === 'agent_retrying') {
        next.status = 'retrying';
        next.attempts = (next.attempts || 1) + 1;
        next.circuitState = 'HALF_OPEN';
      } else if (evt.type === 'agent_fallback') {
        next.status = 'fallback';
        next.usedFallback = true;
        next.circuitState = 'OPEN';
      } else if (evt.type === 'agent_completed') {
        next.status = next.usedFallback ? 'fallback' : 'completed';
        const payload = evt.payload as { latencyMs?: number } | undefined;
        if (payload?.latencyMs !== undefined) next.latencyMs = payload.latencyMs;
      } else if (evt.type === 'agent_failed') {
        next.status = 'failed';
      }
      return { ...prev, [aid]: next };
    });
  };

  const launchAudit = async (override?: Partial<AuditRequest>) => {
    setIsRunning(true);
    setErrorMsg(null);
    setResult(null);
    setReauditResult(null);
    setLiveTrace([]);
    setNodes(makeIdleNodes());

    const payload: AuditRequest = {
      mode: override?.mode ?? mode,
      githubRepo: override?.githubRepo ?? githubRepo,
      targetUrl: override?.targetUrl ?? targetUrl,
      codeSnippet: override?.codeSnippet ?? codeSnippet,
      filename: override?.filename ?? filename,
      scenarioId: override?.scenarioId ?? scenarioId,
      faultInjection: override?.faultInjection ?? faultInjection,
      llm: llmConfig,
    };

    const recordRun = (finalRun: AuditRunResult) => {
      setResult(finalRun);
      setNodes(finalRun.nodes);
      setLiveTrace(finalRun.traceLog);
      setLocalRunStore((prev) => ({ ...prev, [finalRun.runId]: finalRun }));
      setHistory((prev) => {
        const summary: RunSummary = {
          runId: finalRun.runId,
          createdAt: finalRun.createdAt,
          mode: finalRun.mode,
          targetLabel: finalRun.targetLabel,
          faultInjection: finalRun.faultInjection,
          totalDurationMs: finalRun.totalDurationMs,
          gateStatus: finalRun.verification.gateStatus,
          beforeScore: finalRun.verification.beforeScore,
          afterScore: finalRun.verification.afterScore,
          findingCount: finalRun.findings.length,
          patchCount: finalRun.patches.length,
        };
        return [summary, ...prev.filter((r) => r.runId !== finalRun.runId)].slice(0, 12);
      });
    };

    try {
      let ranViaServer = false;
      if (backendAvailable) {
        const res = await fetch('/api/audit/stream', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(payload),
        });
        const ct = res.headers.get('content-type') || '';
        if (res.ok && res.body && ct.includes('text/event-stream')) {
          ranViaServer = true;
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = '';

          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });

            const frames = buffer.split('\n\n');
            buffer = frames.pop() || '';

            for (const frame of frames) {
              const lines = frame.split('\n');
              let eventName = 'message';
              let dataStr = '';
              for (const line of lines) {
                if (line.startsWith('event:')) eventName = line.slice(6).trim();
                if (line.startsWith('data:')) dataStr += line.slice(5).trim();
              }
              if (!dataStr) continue;
              const parsed = JSON.parse(dataStr);
              if (eventName === 'trace') {
                const evt = parsed as TraceEvent;
                setLiveTrace((prev) => [...prev, evt]);
                applyTraceToNodes(evt);
              } else if (eventName === 'result') {
                recordRun(parsed as AuditRunResult);
              } else if (eventName === 'error') {
                setErrorMsg(parsed.message || 'Audit execution failed');
              }
            }
          }
          await refreshHistory();
        }
      }

      if (!ranViaServer) {
        const finalRun = await runBrowserAuditPipeline(payload, (evt) => {
          setLiveTrace((prev) => [...prev, evt]);
          applyTraceToNodes(evt);
        });
        recordRun(finalRun);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setIsRunning(false);
    }
  };

  const handleSandboxReaudit = async () => {
    if (!result) return;
    setIsReauditing(true);
    try {
      if (backendAvailable) {
        const res = await fetch('/api/audit/reaudit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(result),
        });
        if (res.ok) {
          setReauditResult((await res.json()) as SandboxReauditResult);
          return;
        }
      }
      const localRes = await runSandboxPatchReaudit(result);
      setReauditResult(localRes);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setIsReauditing(false);
    }
  };

  const loadHistoricalRun = async (runId: string) => {
    setReauditResult(null);
    if (localRunStore[runId]) {
      const cached = localRunStore[runId];
      setResult(cached);
      setNodes(cached.nodes);
      setLiveTrace(cached.traceLog);
      setErrorMsg(null);
      return;
    }
    const res = await fetch(`/api/runs/${encodeURIComponent(runId)}`);
    if (!res.ok) return;
    const loaded = (await res.json()) as AuditRunResult;
    setResult(loaded);
    setNodes(loaded.nodes);
    setLiveTrace(loaded.traceLog);
    setErrorMsg(null);
  };

  return (
    <div className="mx-auto max-w-7xl px-4 py-6 sm:px-6 lg:px-8">
      {/* Header */}
      <header className="mb-6 flex flex-wrap items-center justify-between gap-4 border-b border-slate-800/80 pb-5">
        <div className="flex items-center gap-3.5">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-emerald-500 text-slate-950 shadow-lg shadow-cyan-500/20">
            <ShieldCheck className="h-6 w-6" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-extrabold tracking-tight text-white">SentinelMesh</h1>
              <span className="rounded-full border border-cyan-500/35 bg-cyan-500/15 px-2.5 py-0.5 font-mono text-[10px] font-bold text-cyan-300">
                5-AGENT DAG v2.0
              </span>
              <span className="rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                {backendAvailable ? 'NODE SSE RUNTIME' : 'EDGE BROWSER RUNTIME'}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Autonomous Multi-Agent GitHub/Web Audit, Circuit-Breaker Remediation &amp; Closed-Loop SARIF 2.1.0 Verification
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowLlmDrawer((v) => !v)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900/90 px-3.5 py-2 text-xs font-semibold text-slate-200 transition hover:border-cyan-500/50"
          >
            <Settings2 className="h-3.5 w-3.5 text-cyan-400" />
            LLM Engine: <span className="font-mono text-cyan-300">{llmConfig.provider}</span>
          </button>
          <button
            type="button"
            disabled={isRunning}
            onClick={() => {
              setMode('scenario');
              setScenarioId('checkout-api-regression');
              setFaultInjection('llm_429');
              launchAudit({ mode: 'scenario', scenarioId: 'checkout-api-regression', faultInjection: 'llm_429' });
            }}
            className="inline-flex items-center gap-1.5 rounded-xl border border-orange-500/40 bg-orange-500/15 px-3.5 py-2 text-xs font-semibold text-orange-200 transition hover:bg-orange-500/25 disabled:opacity-50"
          >
            <Flame className="h-3.5 w-3.5 text-orange-400" />
            Chaos Test (Inject LLM 429)
          </button>
        </div>
      </header>

      {/* Optional BYOK LLM Configuration Drawer */}
      {showLlmDrawer && (
        <div className="mb-5 rounded-2xl border border-cyan-500/30 bg-slate-900/90 p-4">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs font-bold uppercase tracking-wider text-cyan-300">
              Hybrid LLM &amp; Deterministic Fallback Settings (Optional BYOK)
            </span>
            <span className="text-[11px] text-slate-400">
              Works 100% zero-key via verified deterministic policy engine; supply a key to test live LLM synthesis + circuit-breaker failover.
            </span>
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <select
              value={llmConfig.provider}
              onChange={(e) => setLlmConfig({ ...llmConfig, provider: e.target.value as LlmConfigInput['provider'] })}
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              <option value="auto">Auto (Server Env / Deterministic Fallback)</option>
              <option value="openai">OpenAI / Compatible (BYOK)</option>
              <option value="gemini">Google Gemini (BYOK)</option>
              <option value="deterministic">Pure Deterministic Policy Engine</option>
            </select>
            <input
              type="password"
              value={llmConfig.apiKey || ''}
              onChange={(e) => setLlmConfig({ ...llmConfig, apiKey: e.target.value })}
              placeholder="Optional API Key (never stored server-side)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            />
            <input
              type="text"
              value={llmConfig.model || ''}
              onChange={(e) => setLlmConfig({ ...llmConfig, model: e.target.value })}
              placeholder="Model (e.g. gpt-4o-mini or gemini-2.5-flash)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100"
            />
          </div>
        </div>
      )}

      {/* Mission Control Input Panel */}
      <section className="mb-5 rounded-2xl border border-slate-800/90 bg-slate-900/65 p-4 backdrop-blur">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-2">
            {(
              [
                ['github', 'Live GitHub Repo Audit', GitBranch],
                ['scenario', 'Enterprise Incident Scenarios', Sparkles],
                ['url', 'Live Public URL Probe', Globe],
                ['code', 'Code / Config Pre-Deploy Gate', TerminalSquare],
              ] as const
            ).map(([k, label, Icon]) => (
              <button
                key={k}
                type="button"
                onClick={() => setMode(k)}
                className={`inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-semibold transition ${
                  mode === k
                    ? 'bg-cyan-500 text-slate-950 shadow shadow-cyan-500/25'
                    : 'border border-slate-800 bg-slate-950/70 text-slate-300 hover:border-slate-700'
                }`}
              >
                <Icon className="h-3.5 w-3.5" /> {label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <label className="text-xs font-medium text-slate-400">Chaos Fault Injection:</label>
            <select
              value={faultInjection}
              onChange={(e) => setFaultInjection(e.target.value as FaultInjectionMode)}
              className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-amber-200"
            >
              <option value="none">None (Normal Execution)</option>
              <option value="llm_429">Inject LLM HTTP 429 Rate Limit</option>
              <option value="llm_timeout">Inject LLM Timeout (Circuit Breaker)</option>
              <option value="recon_jitter">Inject Edge Socket Jitter (Auto-Retry)</option>
            </select>
          </div>
        </div>

        {mode === 'github' && (
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              value={githubRepo}
              onChange={(e) => setGithubRepo(e.target.value)}
              placeholder="owner/repo or https://github.com/owner/repo (live public GitHub API + Dockerfile/package.json scan)"
              className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <div className="flex flex-wrap gap-1.5">
              {['ashurahen123/sentinel-mesh', 'expressjs/express', 'vitejs/vite'].map((r) => (
                <button
                  key={r}
                  type="button"
                  onClick={() => setGithubRepo(r)}
                  className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-slate-300 hover:border-cyan-500/40"
                >
                  {r}
                </button>
              ))}
            </div>
          </div>
        )}

        {mode === 'scenario' && (
          <div className="grid gap-3 md:grid-cols-3">
            {scenarios.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setScenarioId(s.id)}
                className={`rounded-xl border p-3.5 text-left transition ${
                  scenarioId === s.id
                    ? 'border-cyan-500/70 bg-cyan-500/10 ring-1 ring-cyan-500/30'
                    : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-cyan-300">{s.industry}</span>
                  <span className="rounded bg-rose-500/15 px-1.5 py-0.5 font-mono text-[10px] font-bold text-rose-300">
                    {s.severityTag}
                  </span>
                </div>
                <div className="mt-1.5 text-sm font-bold text-slate-100">{s.title}</div>
                <div className="mt-1 text-xs text-slate-400">{s.subtitle}</div>
              </button>
            ))}
          </div>
        )}

        {mode === 'url' && (
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              type="text"
              value={targetUrl}
              onChange={(e) => setTargetUrl(e.target.value)}
              placeholder="https://example.com (SSRF-hardened: localhost/private IPs automatically blocked)"
              className="flex-1 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2.5 font-mono text-sm text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            <div className="flex gap-1.5">
              {['https://example.com', 'https://news.ycombinator.com', 'http://127.0.0.1:8080'].map((u) => (
                <button
                  key={u}
                  type="button"
                  onClick={() => setTargetUrl(u)}
                  className="rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 font-mono text-[11px] text-slate-300 hover:border-cyan-500/40"
                >
                  {u.includes('127.0.0.1') ? 'Test SSRF Block' : new URL(u).hostname}
                </button>
              ))}
            </div>
          </div>
        )}

        {mode === 'code' && (
          <div className="space-y-2">
            <input
              type="text"
              value={filename}
              onChange={(e) => setFilename(e.target.value)}
              placeholder="Filename (e.g. Dockerfile, nginx.conf, server/checkout.ts)"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-cyan-200 sm:w-80"
            />
            <textarea
              rows={6}
              value={codeSnippet}
              onChange={(e) => setCodeSnippet(e.target.value)}
              className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        )}

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-400">
            <Zap className="mr-1 inline h-3.5 w-3.5 text-emerald-400" />
            Live GitHub REST API scan · SSRF boundary guard · Closed-loop sandbox patch re-audit · SARIF 2.1.0
          </div>
          <button
            type="button"
            disabled={isRunning}
            onClick={() => launchAudit()}
            className="inline-flex items-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-5 py-2.5 text-sm font-bold text-slate-950 shadow-lg shadow-cyan-500/20 transition hover:brightness-110 disabled:opacity-50"
          >
            <Play className="h-4 w-4 fill-current" />
            {isRunning ? 'Executing 5-Agent Swarm...' : 'Run Autonomous Audit'}
          </button>
        </div>

        {errorMsg && (
          <div className="mt-3 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 font-mono text-xs text-rose-200">
            [GUARDRAIL BLOCKED / ERROR] {errorMsg}
          </div>
        )}
      </section>

      {/* Top KPI Summary Bar */}
      {result && (
        <section className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 p-4">
            <div className="text-[11px] font-semibold uppercase text-slate-400">Gate Verdict</div>
            <div
              className={`mt-1 font-mono text-2xl font-extrabold ${
                (reauditResult?.afterGate ?? result.verification.gateStatus) === 'PASS'
                  ? 'text-emerald-400'
                  : (reauditResult?.afterGate ?? result.verification.gateStatus) === 'WARN'
                  ? 'text-amber-400'
                  : 'text-rose-400'
              }`}
            >
              {reauditResult ? `${result.verification.gateStatus} → ${reauditResult.afterGate}` : result.verification.gateStatus}
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 p-4">
            <div className="text-[11px] font-semibold uppercase text-slate-400">Posture Uplift</div>
            <div className="mt-1 font-mono text-2xl font-extrabold text-cyan-300">
              {result.verification.beforeScore} → {reauditResult ? reauditResult.afterScore : result.verification.afterScore}
              <span className="ml-1.5 text-sm text-emerald-400">
                +{(reauditResult ? reauditResult.afterScore : result.verification.afterScore) - result.verification.beforeScore}
              </span>
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 p-4">
            <div className="text-[11px] font-semibold uppercase text-slate-400">Verified Findings</div>
            <div className="mt-1 font-mono text-2xl font-extrabold text-slate-100">
              {result.findings.length}{' '}
              <span className="text-xs font-semibold text-rose-400">
                ({result.findings.filter((f) => f.severity === 'CRITICAL').length} CRIT)
              </span>
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 p-4">
            <div className="text-[11px] font-semibold uppercase text-slate-400">Hallucination Flags</div>
            <div className="mt-1 font-mono text-2xl font-extrabold text-emerald-400">
              {result.verification.hallucinationFlags}
              <span className="ml-1.5 text-xs text-slate-400">({result.verification.evidenceCoveragePct}% cov)</span>
            </div>
          </div>
          <div className="rounded-2xl border border-slate-800 bg-slate-900/65 p-4">
            <div className="text-[11px] font-semibold uppercase text-slate-400">End-to-End Latency</div>
            <div className="mt-1 font-mono text-2xl font-extrabold text-slate-100">
              {result.totalDurationMs}
              <span className="ml-1 text-sm text-slate-400">ms</span>
            </div>
          </div>
        </section>
      )}

      {/* Live DAG Visualization */}
      <div className="mb-5">
        <DagGraph nodes={nodes} isRunning={isRunning} />
      </div>

      {/* Main Evidence & Patch Inspector */}
      <div className="grid gap-5 lg:grid-cols-12">
        <div className="lg:col-span-9">
          <EvidencePanel
            result={result}
            liveTrace={liveTrace}
            reauditResult={reauditResult}
            isReauditing={isReauditing}
            onRunSandboxReaudit={handleSandboxReaudit}
          />
        </div>

        {/* Right Rail: Run History & Architecture Highlights */}
        <aside className="space-y-4 lg:col-span-3">
          <div className="rounded-2xl border border-slate-800/90 bg-slate-900/60 p-4">
            <div className="mb-3 flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-slate-200">
              <History className="h-4 w-4 text-cyan-400" /> Audit Run History
            </div>
            {history.length === 0 ? (
              <p className="text-xs text-slate-500">No runs recorded in this session yet.</p>
            ) : (
              <div className="space-y-2">
                {history.slice(0, 6).map((h) => (
                  <button
                    key={h.runId}
                    type="button"
                    onClick={() => loadHistoricalRun(h.runId)}
                    className={`w-full rounded-xl border p-2.5 text-left transition ${
                      result?.runId === h.runId
                        ? 'border-cyan-500/60 bg-cyan-500/10'
                        : 'border-slate-800 bg-slate-950/70 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between text-[10px] font-mono">
                      <span className="text-slate-400">{h.mode.toUpperCase()}</span>
                      <span
                        className={
                          h.gateStatus === 'PASS'
                            ? 'text-emerald-400'
                            : h.gateStatus === 'WARN'
                            ? 'text-amber-400'
                            : 'text-rose-400'
                        }
                      >
                        {h.gateStatus} · {h.beforeScore}→{h.afterScore}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-xs font-semibold text-slate-200">{h.targetLabel}</div>
                    <div className="mt-0.5 text-[10px] text-slate-500">
                      {h.findingCount} findings · {h.totalDurationMs}ms
                      {h.faultInjection !== 'none' ? ` · chaos:${h.faultInjection}` : ''}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-2xl border border-slate-800/90 bg-slate-900/60 p-4 text-xs text-slate-400">
            <div className="mb-2 flex items-center gap-2 font-bold uppercase tracking-wider text-slate-200">
              <Cpu className="h-4 w-4 text-emerald-400" /> Guardrail Guarantees
            </div>
            <ul className="space-y-1.5 leading-relaxed">
              <li className="flex gap-1.5">
                <Activity className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-400" />
                <span>Per-agent AbortController timeouts, parallel fan-out &amp; clickable JSON handoffs.</span>
              </li>
              <li className="flex gap-1.5">
                <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                <span>DNS + CIDR SSRF boundary blocks localhost, RFC1918 &amp; cloud metadata.</span>
              </li>
              <li className="flex gap-1.5">
                <Flame className="mt-0.5 h-3.5 w-3.5 shrink-0 text-orange-400" />
                <span>Circuit breaker + closed-loop sandbox patch re-verification gate.</span>
              </li>
            </ul>
          </div>
        </aside>
      </div>
    </div>
  );
}
