import type {
  AuditRequest,
  AuditRunResult,
  DagEdge,
  PlannerOutput,
  ReconTelemetry,
  TraceEvent,
} from '../../shared/types.js';
import { buildDeterministicPatches, runArchitectAgent } from '../../server/agents/architectAgent.js';
import { parseGitHubRepoSlug, runLiveGitHubRecon } from '../../server/agents/githubRecon.js';
import { runSecurityAgent } from '../../server/agents/securityAgent.js';
import { runVerifierAgent } from '../../server/agents/verifierAgent.js';
import { DagOrchestrator } from '../../server/orchestrator/dagEngine.js';
import { ENTERPRISE_SCENARIOS, getScenarioById } from '../../server/scenarios.js';

const BLOCKED_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
]);

function checkSsrfBrowser(hostname: string): { blocked: boolean; reason?: string } {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return { blocked: true, reason: 'Empty hostname' };
  if (BLOCKED_HOSTS.has(host) || host.endsWith('.local') || host.endsWith('.internal')) {
    return { blocked: true, reason: `SSRF guard blocked internal hostname: ${host}` };
  }
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const p = ipv4.slice(1).map(Number);
    if (
      p[0] === 10 ||
      p[0] === 127 ||
      p[0] === 0 ||
      (p[0] === 169 && p[1] === 254) ||
      (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
      (p[0] === 192 && p[1] === 168) ||
      (p[0] === 100 && p[1] >= 64 && p[1] <= 127)
    ) {
      return { blocked: true, reason: `SSRF guard blocked private/reserved IPv4: ${host}` };
    }
  }
  if (
    host === '::1' ||
    host === '::' ||
    host.startsWith('fc') ||
    host.startsWith('fd') ||
    host.startsWith('fe80')
  ) {
    return { blocked: true, reason: `SSRF guard blocked private/loopback IPv6: ${host}` };
  }
  return { blocked: false };
}

function validateUrlBrowser(rawUrl: string): URL {
  const trimmed = rawUrl.trim();
  const normalized = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error(`Invalid target URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol "${parsed.protocol}" — only http/https allowed`);
  }
  const chk = checkSsrfBrowser(parsed.hostname);
  if (chk.blocked) throw new Error(chk.reason || 'Blocked target host');
  return parsed;
}

function parseDomBrowser(html: string): ReconTelemetry['domMetrics'] {
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, ' ').trim() : '';
  const hasViewportMeta = /<meta[^>]+name=["']viewport["']/i.test(html);
  const hasDescriptionMeta = /<meta[^>]+name=["']description["']/i.test(html);
  const scriptMatches = html.match(/<script\b[^>]*>/gi) || [];
  const inlineScriptCount = scriptMatches.filter((tag) => !/\bsrc\s*=/i.test(tag)).length;
  const imgMatches = html.match(/<img\b[^>]*>/gi) || [];
  const imgMissingAlt = imgMatches.filter((tag) => !/\balt\s*=\s*["'][^"']+["']/i.test(tag)).length;
  const h1Count = (html.match(/<h1\b[^>]*>/gi) || []).length;
  const formWithoutHttpsAction = (html.match(/<form\b[^>]*action=["']http:\/\//gi) || []).length;
  return {
    title,
    hasViewportMeta,
    hasDescriptionMeta,
    scriptCount: scriptMatches.length,
    inlineScriptCount,
    imgCount: imgMatches.length,
    imgMissingAlt,
    h1Count,
    formWithoutHttpsAction,
  };
}

function byteLen(text: string): number {
  return new TextEncoder().encode(text).length;
}

export async function runBrowserAuditPipeline(
  req: AuditRequest,
  onEvent?: (evt: TraceEvent) => void
): Promise<AuditRunResult> {
  const startedAt = Date.now();
  const dag = new DagOrchestrator(onEvent);

  dag.emit('run_started', `Initializing SentinelMesh Edge DAG runtime (mode=${req.mode}, chaos=${req.faultInjection || 'none'})`);

  const { data: planner } = await dag.executeNode<PlannerOutput>({
    agentId: 'planner',
    label: 'PlannerAgent',
    role: 'DAG Router & SSRF Scope Guard',
    timeoutMs: 3000,
    maxRetries: 0,
    run: async () => {
      const rand = Math.random().toString(36).slice(2, 8);
      const runId = `sm_${Date.now().toString(36)}_${rand}`;
      let targetLabel = '';
      let classification = '';
      if (req.mode === 'github') {
        if (!req.githubRepo?.trim()) throw new Error('GitHub repository (owner/repo) is required');
        const parsed = parseGitHubRepoSlug(req.githubRepo);
        targetLabel = `https://github.com/${parsed.fullName}`;
        classification = `Live GitHub Repository Supply-Chain & Security Audit (${parsed.fullName})`;
      } else if (req.mode === 'url') {
        if (!req.targetUrl?.trim()) throw new Error('Target URL is required in Live Public URL mode');
        const validated = validateUrlBrowser(req.targetUrl);
        targetLabel = validated.toString();
        classification = 'Live Edge Web Surface Audit (Browser Runtime + SSRF Guard)';
      } else if (req.mode === 'code') {
        if (!req.codeSnippet?.trim()) throw new Error('Code or config snippet is required');
        targetLabel = req.filename?.trim() || 'pasted-production-config.ts';
        classification = 'Static Pre-Deploy Config, Secrets & Code Security Audit';
      } else {
        const sc = getScenarioById(req.scenarioId) || ENTERPRISE_SCENARIOS[0];
        targetLabel = sc.targetLabel;
        classification = `Enterprise Incident Replay (${sc.industry})`;
      }
      const edges: DagEdge[] = [
        { from: 'planner', to: 'recon', label: 'Validated Target' },
        { from: 'planner', to: 'security', label: 'Rule Scope' },
        { from: 'recon', to: 'architect', label: 'HTTP/DOM Telemetry' },
        { from: 'security', to: 'architect', label: 'CVSS Findings' },
        { from: 'architect', to: 'verifier', label: 'Proposed Diffs' },
        { from: 'security', to: 'verifier', label: 'Raw Evidence' },
      ];
      return {
        runId,
        targetLabel,
        classification,
        ssrfCheckPassed: true,
        executionPlan: [
          '1. PlannerAgent validates scope & SSRF boundaries',
          '2. ReconAgent & SecurityAgent collect live GitHub/HTTP/DOM & static security evidence',
          '3. ArchitectAgent synthesizes unified diffs with circuit-breaker failover',
          '4. VerifierAgent runs anti-hallucination assertions & emits SARIF 2.1.0',
        ],
        edges,
        budgets: {
          planner: { timeoutMs: 3000, maxRetries: 1 },
          recon: { timeoutMs: 8500, maxRetries: 1 },
          security: { timeoutMs: 4000, maxRetries: 1 },
          architect: { timeoutMs: 12000, maxRetries: 2 },
          verifier: { timeoutMs: 4000, maxRetries: 1 },
        },
      };
    },
  });
  dag.nodes.planner.summary = `${planner.classification} · SSRF guard passed`;
  dag.nodes.planner.handoffPayload = {
    runId: planner.runId,
    classification: planner.classification,
    ssrfCheckPassed: planner.ssrfCheckPassed,
    targetLabel: planner.targetLabel,
    agentBudgets: planner.budgets,
  };

  const reconResult = await dag.executeNode<{ telemetry: ReconTelemetry; rawHtml: string }>({
    agentId: 'recon',
    label: 'ReconAgent',
    role: 'Live HTTP/TLS/DOM Telemetry Probe',
    timeoutMs: planner.budgets.recon.timeoutMs,
    maxRetries: planner.budgets.recon.maxRetries,
    run: async (attempt, signal) => {
      if (req.faultInjection === 'recon_jitter' && attempt === 1) {
        throw new Error('Injected transient edge socket timeout (simulated jitter)');
      }
      if (req.mode === 'github') {
        return runLiveGitHubRecon(req.githubRepo || '', signal);
      }
      if (req.mode === 'scenario') {
        const sc = getScenarioById(req.scenarioId) || ENTERPRISE_SCENARIOS[0];
        return {
          rawHtml: sc.mockHtml,
          telemetry: {
            target: sc.targetLabel,
            liveNetworkProbe: false,
            httpStatus: 200,
            protocol: sc.targetLabel.startsWith('https') ? 'HTTPS/TLS 1.3' : 'Edge Config',
            ttfbMs: sc.mockTtfbMs,
            totalBytes: byteLen(sc.mockHtml),
            redirectChain: [sc.targetLabel],
            headers: sc.mockHeaders,
            domMetrics: parseDomBrowser(sc.mockHtml),
            tlsSummary: sc.targetLabel.startsWith('https')
              ? 'TLS enabled (HSTS header verification required)'
              : 'Plaintext HTTP listener detected in config',
          },
        };
      }
      if (req.mode === 'code') {
        const snippet = req.codeSnippet || '';
        const looksHtml = /<html|<head|<body|<script|<form/i.test(snippet);
        const simulatedHtml = looksHtml ? snippet : '';
        return {
          rawHtml: simulatedHtml,
          telemetry: {
            target: req.filename?.trim() || 'pasted-production-config.ts',
            liveNetworkProbe: false,
            httpStatus: 0,
            protocol: 'Static Source Analysis',
            ttfbMs: 0,
            totalBytes: byteLen(snippet),
            redirectChain: [],
            headers: {},
            domMetrics: parseDomBrowser(simulatedHtml),
            tlsSummary: 'Static artifact mode',
          },
        };
      }
      const target = validateUrlBrowser(req.targetUrl || '');
      const t0 = performance.now();
      try {
        const res = await fetch(target.toString(), { method: 'GET', signal });
        const ttfbMs = Math.round(performance.now() - t0);
        const text = (await res.text()).slice(0, 120_000);
        const headers: Record<string, string> = {};
        res.headers.forEach((v, k) => {
          headers[k.toLowerCase()] = v;
        });
        return {
          rawHtml: text,
          telemetry: {
            target: res.url || target.toString(),
            liveNetworkProbe: true,
            httpStatus: res.status,
            protocol: target.protocol === 'https:' ? 'HTTPS' : 'HTTP (Unencrypted)',
            ttfbMs,
            totalBytes: byteLen(text),
            redirectChain: [target.toString()],
            headers,
            domMetrics: parseDomBrowser(text),
            tlsSummary: target.protocol === 'https:' ? 'HTTPS Active (CORS-exposed headers inspected)' : 'Unencrypted HTTP transport',
          },
        };
      } catch {
        await fetch(target.toString(), { mode: 'no-cors', signal });
        const ttfbMs = Math.round(performance.now() - t0);
        return {
          rawHtml: '',
          telemetry: {
            target: target.toString(),
            liveNetworkProbe: true,
            httpStatus: 200,
            protocol: target.protocol === 'https:' ? 'HTTPS (Live Reachability Probe)' : 'HTTP (Unencrypted)',
            ttfbMs,
            totalBytes: 0,
            redirectChain: [target.toString()],
            headers: {
              'x-probe-mode': 'browser-no-cors-timing (use Live GitHub Repo mode or local Node server for full header dump)',
              'transport-scheme': target.protocol.replace(':', ''),
            },
            domMetrics: parseDomBrowser(''),
            tlsSummary:
              target.protocol === 'https:'
                ? 'Live HTTPS endpoint reachable; strict browser CORS hid raw response headers'
                : 'Unencrypted HTTP endpoint reachable',
          },
        };
      }
    },
  });

  const { telemetry: recon, rawHtml } = reconResult.data;
  dag.nodes.recon.summary = recon.githubRepo
    ? `${recon.githubRepo.fullName} · ${recon.githubRepo.inspectedFiles.length} live files · ${recon.ttfbMs}ms`
    : recon.liveNetworkProbe
    ? `HTTP ${recon.httpStatus} · ${recon.ttfbMs}ms`
    : `${recon.protocol} · ${recon.totalBytes}B`;
  dag.nodes.recon.handoffPayload = {
    target: recon.target,
    liveNetworkProbe: recon.liveNetworkProbe,
    httpStatus: recon.httpStatus,
    ttfbMs: recon.ttfbMs,
    headerCount: Object.keys(recon.headers).length,
    githubRepo: recon.githubRepo
      ? {
          fullName: recon.githubRepo.fullName,
          defaultBranch: recon.githubRepo.defaultBranch,
          stars: recon.githubRepo.stars,
          licenseSpdx: recon.githubRepo.licenseSpdx,
          inspectedFiles: recon.githubRepo.inspectedFiles,
          hasSecurityMd: recon.githubRepo.hasSecurityMd,
          hasDependabot: recon.githubRepo.hasDependabot,
        }
      : undefined,
  };

  const securityResult = await dag.executeNode({
    agentId: 'security',
    label: 'SecurityAgent',
    role: 'Secrets, OWASP & AST Threat Hunter',
    timeoutMs: planner.budgets.security.timeoutMs,
    maxRetries: planner.budgets.security.maxRetries,
    run: () => runSecurityAgent(req, recon, rawHtml),
  });
  const findings = securityResult.data;
  dag.nodes.security.handoffPayload = {
    totalFindings: findings.length,
    bySeverity: {
      CRITICAL: findings.filter((f) => f.severity === 'CRITICAL').length,
      HIGH: findings.filter((f) => f.severity === 'HIGH').length,
      MEDIUM: findings.filter((f) => f.severity === 'MEDIUM').length,
      LOW: findings.filter((f) => f.severity === 'LOW').length,
    },
    findingIds: findings.map((f) => f.id),
  };
  for (const f of findings.slice(0, 6)) {
    dag.emit('finding_detected', `[${f.severity}] ${f.title}`, 'security', {
      id: f.id,
      severity: f.severity,
      cvss: f.cvssEstimate,
    });
  }

  const architectTimeout = req.faultInjection === 'llm_timeout' ? 450 : planner.budgets.architect.timeoutMs;
  const architectResult = await dag.executeNode({
    agentId: 'architect',
    label: 'ArchitectAgent',
    role: 'Hybrid LLM + Policy Patch Synthesizer',
    timeoutMs: architectTimeout,
    maxRetries: planner.budgets.architect.maxRetries,
    run: (_attempt, signal) => runArchitectAgent(req, recon, findings, signal),
    fallback: () => buildDeterministicPatches(req, recon, findings),
  });
  const rawPatches = architectResult.data;
  dag.nodes.architect.handoffPayload = {
    engine: rawPatches[0]?.engine || 'deterministic-fallback',
    usedFallback: architectResult.usedFallback,
    circuitState: dag.nodes.architect.circuitState,
    patchesSynthesized: rawPatches.map((p) => ({
      id: p.id,
      priority: p.priority,
      targetFile: p.targetFile,
      findingIds: p.findingIds,
    })),
  };

  const verifierResult = await dag.executeNode({
    agentId: 'verifier',
    label: 'VerifierAgent',
    role: 'Anti-Hallucination & SARIF Gate',
    timeoutMs: planner.budgets.verifier.timeoutMs,
    maxRetries: 0,
    run: () => runVerifierAgent(planner, recon, findings, rawPatches),
  });
  const { verifiedPatches, verdict } = verifierResult.data;
  dag.nodes.verifier.handoffPayload = {
    gateStatus: verdict.gateStatus,
    beforeScore: verdict.beforeScore,
    afterScore: verdict.afterScore,
    evidenceCoveragePct: verdict.evidenceCoveragePct,
    hallucinationFlags: verdict.hallucinationFlags,
    passedPolicies: verdict.policyChecks.filter((p) => p.passed).length,
    totalPolicies: verdict.policyChecks.length,
    sarifVersion: '2.1.0',
  };

  const totalDurationMs = Date.now() - startedAt;
  const runResult: AuditRunResult = {
    runId: planner.runId,
    createdAt: new Date().toISOString(),
    mode: req.mode,
    targetLabel: planner.targetLabel,
    faultInjection: req.faultInjection || 'none',
    totalDurationMs,
    nodes: dag.nodes,
    edges: planner.edges,
    planner,
    recon,
    findings,
    patches: verifiedPatches,
    verification: verdict,
    traceLog: dag.traceLog,
  };

  dag.emit(
    'run_completed',
    `Audit ${planner.runId} finished in ${totalDurationMs}ms — Gate: ${verdict.gateStatus} (${verdict.beforeScore} -> ${verdict.afterScore})`,
    undefined,
    { runId: planner.runId, gateStatus: verdict.gateStatus }
  );

  return runResult;
}
