import type { AuditRequest, AuditRunResult, TraceEvent } from '../../shared/types.js';
import { buildDeterministicPatches, runArchitectAgent } from '../agents/architectAgent.js';
import { runPlannerAgent } from '../agents/plannerAgent.js';
import { runReconAgent } from '../agents/reconAgent.js';
import { runSecurityAgent } from '../agents/securityAgent.js';
import { runVerifierAgent } from '../agents/verifierAgent.js';
import { DagOrchestrator } from './dagEngine.js';

export async function runAuditPipeline(
  req: AuditRequest,
  onEvent?: (evt: TraceEvent) => void
): Promise<AuditRunResult> {
  const startedAt = Date.now();
  const dag = new DagOrchestrator(onEvent);

  dag.emit('run_started', `Initializing SentinelMesh DAG audit (mode=${req.mode}, chaos=${req.faultInjection || 'none'})`);

  // Stage 1: PlannerAgent (Scope + SSRF validation + DAG blueprint)
  const { data: planner } = await dag.executeNode({
    agentId: 'planner',
    label: 'PlannerAgent',
    role: 'DAG Router & SSRF Scope Guard',
    timeoutMs: 3000,
    maxRetries: 0,
    run: () => runPlannerAgent(req),
  });
  dag.nodes.planner.summary = `${planner.classification} · SSRF guard passed`;

  // Stage 2: Parallel Fan-out — ReconAgent + Pre-Recon Static Security pre-check
  // Recon runs first/in-parallel with quick static check; Security merges Recon telemetry for full accuracy
  const reconResult = await dag.executeNode({
    agentId: 'recon',
    label: 'ReconAgent',
    role: 'Live HTTP/TLS/DOM Telemetry Probe',
    timeoutMs: planner.budgets.recon.timeoutMs,
    maxRetries: planner.budgets.recon.maxRetries,
    run: (attempt, signal) => runReconAgent(req, attempt, signal),
    fallback: (err) => ({
      rawHtml: '',
      telemetry: {
        target: planner.targetLabel,
        liveNetworkProbe: false,
        httpStatus: 0,
        protocol: 'Probe Fallback',
        ttfbMs: 0,
        totalBytes: 0,
        redirectChain: [],
        headers: {},
        domMetrics: {
          title: '',
          hasViewportMeta: true,
          hasDescriptionMeta: true,
          scriptCount: 0,
          inlineScriptCount: 0,
          imgCount: 0,
          imgMissingAlt: 0,
          h1Count: 0,
          formWithoutHttpsAction: 0,
        },
        tlsSummary: `Live probe degraded (${err.message}); continued with static inspection`,
      },
    }),
  });

  const { telemetry: recon, rawHtml } = reconResult.data;
  dag.nodes.recon.summary = recon.liveNetworkProbe
    ? `HTTP ${recon.httpStatus} · ${recon.ttfbMs}ms TTFB · ${Object.keys(recon.headers).length} headers`
    : `${recon.protocol} · ${recon.totalBytes}B analyzed`;

  const securityResult = await dag.executeNode({
    agentId: 'security',
    label: 'SecurityAgent',
    role: 'Secrets, OWASP & AST Threat Hunter',
    timeoutMs: planner.budgets.security.timeoutMs,
    maxRetries: planner.budgets.security.maxRetries,
    run: () => runSecurityAgent(req, recon, rawHtml),
  });
  const findings = securityResult.data;
  dag.nodes.security.summary = `${findings.length} finding(s) (${findings.filter((f) => f.severity === 'CRITICAL').length} CRITICAL)`;

  for (const f of findings.slice(0, 6)) {
    dag.emit('finding_detected', `[${f.severity}] ${f.title}`, 'security', {
      id: f.id,
      severity: f.severity,
      cvss: f.cvssEstimate,
    });
  }

  // Stage 3: ArchitectAgent (Hybrid LLM + Circuit-Breaker Deterministic Fallback Guardrail)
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
  dag.nodes.architect.summary = architectResult.usedFallback
    ? `Circuit breaker tripped -> ${rawPatches.length} fallback patch(es) synthesized`
    : `${rawPatches.length} patch(es) synthesized (${rawPatches[0]?.engine || 'deterministic'})`;

  // Stage 4: VerifierAgent (Independent Anti-Hallucination & SARIF Gate)
  const verifierResult = await dag.executeNode({
    agentId: 'verifier',
    label: 'VerifierAgent',
    role: 'Anti-Hallucination & SARIF Gate',
    timeoutMs: planner.budgets.verifier.timeoutMs,
    maxRetries: 0,
    run: () => runVerifierAgent(planner, recon, findings, rawPatches),
  });
  const { verifiedPatches, verdict } = verifierResult.data;
  dag.nodes.verifier.summary = `Gate ${verdict.gateStatus} · Score ${verdict.beforeScore} -> ${verdict.afterScore} (+${verdict.scoreDelta})`;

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
