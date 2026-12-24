import React, { useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCheck,
  Code2,
  Copy,
  Download,
  FileJson,
  Globe,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { AuditRunResult, SandboxReauditResult, Severity, TraceEvent } from '../../shared/types.js';

interface EvidencePanelProps {
  result: AuditRunResult | null;
  liveTrace: TraceEvent[];
  reauditResult: SandboxReauditResult | null;
  isReauditing: boolean;
  onRunSandboxReaudit: () => void;
}

type TabKey = 'findings' | 'patches' | 'verification' | 'recon' | 'trace';

function severityStyle(sev: Severity): string {
  switch (sev) {
    case 'CRITICAL':
      return 'border-rose-500/40 bg-rose-500/15 text-rose-300';
    case 'HIGH':
      return 'border-orange-500/40 bg-orange-500/15 text-orange-300';
    case 'MEDIUM':
      return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    case 'LOW':
      return 'border-cyan-500/40 bg-cyan-500/15 text-cyan-300';
    default:
      return 'border-slate-600/40 bg-slate-700/20 text-slate-300';
  }
}

export const EvidencePanel: React.FC<EvidencePanelProps> = ({
  result,
  liveTrace,
  reauditResult,
  isReauditing,
  onRunSandboxReaudit,
}) => {
  const [activeTab, setActiveTab] = useState<TabKey>('findings');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyText = async (key: string, text: string) => {
    await navigator.clipboard.writeText(text);
    setCopiedId(key);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  };

  const tabs: Array<{ key: TabKey; label: string; count?: number }> = [
    { key: 'findings', label: 'Verified Findings', count: result?.findings.length },
    { key: 'patches', label: 'Auto-Remediation Diffs', count: result?.patches.length },
    { key: 'verification', label: 'Verifier Gate & SARIF' },
    { key: 'recon', label: 'Live Telemetry / Repo' },
    { key: 'trace', label: 'SSE Execution Trace', count: liveTrace.length },
  ];

  return (
    <div className="rounded-2xl border border-slate-800/90 bg-slate-900/60 backdrop-blur">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
        <div className="flex flex-wrap gap-1.5">
          {tabs.map((t) => (
            <button
              key={t.key}
              type="button"
              onClick={() => setActiveTab(t.key)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                activeTab === t.key
                  ? 'bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40'
                  : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-200'
              }`}
            >
              {t.label}
              {typeof t.count === 'number' && (
                <span className="ml-1.5 rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                  {t.count}
                </span>
              )}
            </button>
          ))}
        </div>

        {result && (
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={isReauditing || result.patches.length === 0}
              onClick={() => {
                setActiveTab('patches');
                onRunSandboxReaudit();
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/50 bg-emerald-500/15 px-3 py-1.5 text-xs font-semibold text-emerald-200 transition hover:bg-emerald-500/25 disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isReauditing ? 'animate-spin' : ''}`} />
              {isReauditing ? 'Re-Auditing Sandbox...' : 'Apply Patches & Re-Verify'}
            </button>
            <button
              type="button"
              onClick={() =>
                downloadFile(
                  `sentinel-audit-${result.runId}.md`,
                  result.verification.markdownReport,
                  'text/markdown'
                )
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-200"
            >
              <Download className="h-3.5 w-3.5" /> Export MD
            </button>
            <button
              type="button"
              onClick={() =>
                downloadFile(
                  `sentinel-audit-${result.runId}.sarif.json`,
                  JSON.stringify(result.verification.sarifReport, null, 2),
                  'application/json'
                )
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-emerald-500/50 hover:text-emerald-200"
            >
              <FileJson className="h-3.5 w-3.5" /> Export SARIF 2.1
            </button>
          </div>
        )}
      </div>

      <div className="p-4">
        {/* Closed-Loop Sandbox Re-Audit Proof Banner (shown across Findings/Patches/Verification once run) */}
        {reauditResult && (
          <div className="mb-4 rounded-xl border border-emerald-500/45 bg-emerald-500/10 p-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-emerald-400" />
                <div>
                  <div className="text-xs font-bold uppercase tracking-wider text-emerald-300">
                    Closed-Loop Sandbox Patch Verification Passed
                  </div>
                  <p className="mt-1 text-xs text-slate-200">{reauditResult.proofSummary}</p>
                </div>
              </div>
              <div className="flex items-center gap-2 font-mono text-xs">
                <span className="rounded-lg border border-rose-500/30 bg-rose-500/15 px-2.5 py-1 text-rose-200">
                  BEFORE: {reauditResult.beforeGate} ({reauditResult.beforeScore})
                </span>
                <span className="text-slate-400">→</span>
                <span className="rounded-lg border border-emerald-500/50 bg-emerald-500/20 px-2.5 py-1 font-bold text-emerald-200">
                  AFTER: {reauditResult.afterGate} ({reauditResult.afterScore}/100)
                </span>
              </div>
            </div>
          </div>
        )}

        {/* Findings Tab */}
        <div className={activeTab === 'findings' ? 'space-y-3' : 'hidden'}>
          {!result ? (
            <p className="py-10 text-center text-sm text-slate-400">
              Audit any public GitHub repository, live URL, code snippet, or enterprise scenario above to stream real multi-agent findings.
            </p>
          ) : result.findings.length === 0 ? (
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-6 text-center text-emerald-200">
              <CheckCircle2 className="mx-auto mb-2 h-8 w-8" />
              <p className="font-semibold">Zero vulnerabilities detected across all active security &amp; supply-chain rules.</p>
            </div>
          ) : (
            result.findings.map((f) => (
              <div
                key={f.id}
                className="rounded-xl border border-slate-800 bg-slate-950/70 p-4 transition hover:border-slate-700"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded border px-2 py-0.5 font-mono text-[11px] font-bold ${severityStyle(f.severity)}`}>
                      {f.severity}
                    </span>
                    <span className="font-mono text-xs text-slate-400">{f.id}</span>
                    {f.cwe && <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">{f.cwe}</span>}
                    <h3 className="text-sm font-semibold text-slate-100">{f.title}</h3>
                  </div>
                  <span className="font-mono text-xs font-semibold text-slate-300">CVSS {f.cvssEstimate.toFixed(1)}</span>
                </div>
                <p className="mt-2 font-mono text-xs text-cyan-300/90">Evidence: {f.evidence}</p>
                <p className="mt-1 text-xs text-slate-400">
                  <span className="font-semibold text-slate-300">Location:</span> {f.location} — {f.impact}
                </p>
              </div>
            ))
          )}
        </div>

        {/* Patches Tab */}
        <div className={activeTab === 'patches' ? 'space-y-4' : 'hidden'}>
          {!result ? (
            <p className="py-10 text-center text-sm text-slate-400">
              Unified remediation diffs synthesized by ArchitectAgent and verified by VerifierAgent will appear here.
            </p>
          ) : (
            result.patches.map((p) => (
              <div key={p.id} className="overflow-hidden rounded-xl border border-slate-800 bg-slate-950/80">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/70 px-4 py-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <Code2 className="h-4 w-4 text-cyan-400" />
                    <span className="rounded bg-cyan-500/20 px-1.5 py-0.5 font-mono text-[11px] font-bold text-cyan-300">
                      {p.priority}
                    </span>
                    <span className="text-sm font-semibold text-slate-100">{p.title}</span>
                    <span className="rounded border border-slate-700 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      {p.engine}
                    </span>
                    {p.verified && (
                      <span className="inline-flex items-center gap-1 rounded bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold text-emerald-300">
                        <CheckCircle2 className="h-3 w-3" /> Verified
                      </span>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => copyText(p.id, p.unifiedDiff)}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs text-slate-200 hover:border-cyan-500/50"
                  >
                    {copiedId === p.id ? <ClipboardCheck className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedId === p.id ? 'Copied Diff' : 'Copy Diff'}
                  </button>
                </div>
                <div className="px-4 py-2 text-xs text-slate-400">
                  Target: <code className="text-slate-200">{p.targetFile}</code> · Covers:{' '}
                  <code className="text-cyan-300">{p.findingIds.join(', ') || 'Baseline'}</code> · Est. {p.effortMinutes} min ·{' '}
                  {p.rationale}
                </div>
                <pre className="overflow-x-auto bg-[#04070f] p-4 font-mono text-xs leading-relaxed">
                  {p.unifiedDiff.split('\n').map((line, i) => {
                    const cls = line.startsWith('+') && !line.startsWith('+++')
                      ? 'text-emerald-300 bg-emerald-500/10 block px-1'
                      : line.startsWith('-') && !line.startsWith('---')
                      ? 'text-rose-300 bg-rose-500/10 block px-1'
                      : line.startsWith('@@')
                      ? 'text-cyan-300 block px-1'
                      : 'text-slate-400 block px-1';
                    return (
                      <span key={i} className={cls}>
                        {line}
                      </span>
                    );
                  })}
                </pre>
              </div>
            ))
          )}
        </div>

        {/* Verification Gate Tab */}
        <div className={activeTab === 'verification' ? 'space-y-4' : 'hidden'}>
          {!result ? (
            <p className="py-10 text-center text-sm text-slate-400">
              Independent anti-hallucination verification &amp; CI policy gate assertions appear after execution.
            </p>
          ) : (
            <>
              <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-4">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="text-xs font-semibold uppercase tracking-wider text-slate-400">Executive Gate Summary</p>
                    <p className="mt-1 text-sm text-slate-200">{result.verification.executiveSummary}</p>
                  </div>
                  <div className="flex items-center gap-3">
                    <div className="rounded-xl border border-slate-800 bg-slate-900 px-3.5 py-2 text-center">
                      <div className="text-[10px] uppercase text-slate-400">Before → After</div>
                      <div className="font-mono text-lg font-bold text-emerald-300">
                        {result.verification.beforeScore} → {result.verification.afterScore}
                      </div>
                    </div>
                    <div
                      className={`rounded-xl border px-3.5 py-2 text-center font-mono text-sm font-bold ${
                        result.verification.gateStatus === 'PASS'
                          ? 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300'
                          : result.verification.gateStatus === 'WARN'
                          ? 'border-amber-500/40 bg-amber-500/15 text-amber-300'
                          : 'border-rose-500/40 bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      GATE: {result.verification.gateStatus}
                    </div>
                  </div>
                </div>
              </div>

              <div className="grid gap-3 md:grid-cols-2">
                {result.verification.policyChecks.map((chk) => (
                  <div
                    key={chk.rule}
                    className="flex items-start gap-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5"
                  >
                    {chk.passed ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    ) : (
                      <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
                    )}
                    <div>
                      <div className="text-xs font-semibold text-slate-100">{chk.rule}</div>
                      <div className="mt-0.5 text-xs text-slate-400">{chk.detail}</div>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Live HTTP / GitHub Repo Recon Tab */}
        <div className={activeTab === 'recon' ? 'space-y-4' : 'hidden'}>
          {!result ? (
            <p className="py-10 text-center text-sm text-slate-400">
              Live GitHub API repo artifacts, HTTP response headers, TTFB latency, and DOM telemetry appear here.
            </p>
          ) : (
            <>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="flex items-center gap-1.5 text-[11px] text-slate-400">
                    <Globe className="h-3.5 w-3.5 text-cyan-400" /> Transport / Status
                  </div>
                  <div className="mt-1 font-mono text-sm font-bold text-slate-100">
                    {result.recon.liveNetworkProbe ? `LIVE HTTP ${result.recon.httpStatus}` : result.recon.protocol}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="text-[11px] text-slate-400">Origin TTFB / Bytes</div>
                  <div className="mt-1 font-mono text-sm font-bold text-slate-100">
                    {result.recon.ttfbMs}ms · {(result.recon.totalBytes / 1024).toFixed(1)} KB
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="text-[11px] text-slate-400">
                    {result.recon.githubRepo ? 'Live Files Inspected' : 'DOM Scripts / Inline'}
                  </div>
                  <div className="mt-1 font-mono text-sm font-bold text-slate-100">
                    {result.recon.githubRepo
                      ? `${result.recon.githubRepo.inspectedFiles.length} config/supply-chain`
                      : `${result.recon.domMetrics.scriptCount} total / ${result.recon.domMetrics.inlineScriptCount} inline`}
                  </div>
                </div>
                <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
                  <div className="text-[11px] text-slate-400">
                    {result.recon.githubRepo ? 'Repo Stars / License' : 'A11y / Viewport'}
                  </div>
                  <div className="mt-1 font-mono text-sm font-bold text-slate-100">
                    {result.recon.githubRepo
                      ? `★ ${result.recon.githubRepo.stars} · ${result.recon.githubRepo.licenseSpdx || 'No License'}`
                      : `${result.recon.domMetrics.imgMissingAlt} missing alt · ${result.recon.domMetrics.hasViewportMeta ? 'Viewport OK' : 'No Viewport'}`}
                  </div>
                </div>
              </div>

              <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-950/70">
                <table className="w-full min-w-[520px] text-left text-xs">
                  <thead className="border-b border-slate-800 bg-slate-900/70 text-slate-400">
                    <tr>
                      <th className="px-4 py-2.5 font-semibold">Observed Telemetry / Header Key</th>
                      <th className="px-4 py-2.5 font-semibold">Observed Live Value</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {Object.keys(result.recon.headers).length === 0 ? (
                      <tr>
                        <td colSpan={2} className="px-4 py-4 text-slate-400">
                          Static artifact mode — no network headers probed.
                        </td>
                      </tr>
                    ) : (
                      Object.entries(result.recon.headers).map(([k, v]) => (
                        <tr key={k}>
                          <td className="px-4 py-2 text-cyan-300">{k}</td>
                          <td className="px-4 py-2 break-all text-slate-300">{v}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </>
          )}
        </div>

        {/* Live SSE Trace Tab */}
        <div className={activeTab === 'trace' ? '' : 'hidden'}>
          <div className="max-h-[380px] space-y-1.5 overflow-y-auto rounded-xl border border-slate-800 bg-[#04070f] p-3.5 font-mono text-xs">
            {liveTrace.length === 0 ? (
              <div className="flex items-center gap-2 py-8 text-slate-500">
                <Terminal className="h-4 w-4" /> Awaiting SSE telemetry events...
              </div>
            ) : (
              liveTrace.map((ev) => (
                <div key={ev.seq} className="flex items-start gap-2.5 border-b border-slate-900/80 pb-1.5">
                  <span className="shrink-0 text-slate-500">#{String(ev.seq).padStart(2, '0')}</span>
                  <span
                    className={`shrink-0 rounded px-1.5 py-0.5 text-[10px] font-bold ${
                      ev.type === 'agent_fallback'
                        ? 'bg-orange-500/20 text-orange-300'
                        : ev.type === 'agent_retrying'
                        ? 'bg-amber-500/20 text-amber-300'
                        : ev.type === 'finding_detected'
                        ? 'bg-rose-500/20 text-rose-300'
                        : ev.type === 'agent_completed' || ev.type === 'run_completed'
                        ? 'bg-emerald-500/20 text-emerald-300'
                        : 'bg-cyan-500/20 text-cyan-300'
                    }`}
                  >
                    {ev.agentId ? ev.agentId.toUpperCase() : 'DAG'}
                  </span>
                  <span className="text-slate-200">{ev.message}</span>
                </div>
              ))
            )}
          </div>
          {result?.nodes.architect.usedFallback && (
            <div className="mt-3 flex items-center gap-2 rounded-xl border border-orange-500/35 bg-orange-500/10 px-3.5 py-2.5 text-xs text-orange-200">
              <AlertTriangle className="h-4 w-4 shrink-0 text-orange-400" />
              Circuit Breaker Demonstration Confirmed: Upstream LLM fault was caught after retries, tripping deterministic policy fallback with zero pipeline outage.
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
