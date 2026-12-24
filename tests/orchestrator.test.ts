import { describe, expect, it } from 'vitest';
import { parseGitHubRepoSlug } from '../server/agents/githubRecon.js';
import { isPrivateOrBlockedHost, validatePublicTargetUrl } from '../server/agents/plannerAgent.js';
import { runSandboxPatchReaudit } from '../server/agents/sandboxReaudit.js';
import { runSecurityAgent } from '../server/agents/securityAgent.js';
import { runVerifierAgent } from '../server/agents/verifierAgent.js';
import { runAuditPipeline } from '../server/orchestrator/runPipeline.js';
import { runBrowserAuditPipeline } from '../src/engine/browserRuntime.js';
import type { ReconTelemetry, RemediationPatch } from '../shared/types.js';

describe('SentinelMesh v2.0 Multi-Agent Orchestrator, Supply-Chain & Closed-Loop Guardrails', () => {
  it('1. blocks SSRF targets across loopback, RFC1918, IPv6, and cloud metadata IPs', () => {
    const blocked = [
      'http://127.0.0.1:8080/admin',
      'http://localhost:3000',
      'http://169.254.169.254/latest/meta-data/',
      'http://10.0.0.15/internal',
      'http://192.168.1.1/router',
      'http://[::1]:5173',
      'http://metadata.google.internal/',
    ];
    for (const url of blocked) {
      expect(() => validatePublicTargetUrl(url)).toThrow();
    }
    expect(isPrivateOrBlockedHost('example.com').blocked).toBe(false);
    expect(validatePublicTargetUrl('https://example.com').hostname).toBe('example.com');
  });

  it('2. detects secrets, SQLi, wildcard CORS+credentials and populates all 5 DAG node handoff payloads', async () => {
    const result = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'checkout-api-regression',
      faultInjection: 'none',
    });

    expect(result.findings.length).toBeGreaterThanOrEqual(5);
    expect(result.findings.some((f) => f.category === 'SECRETS')).toBe(true);
    expect(result.findings.some((f) => f.cwe === 'CWE-89')).toBe(true);
    expect(result.findings.some((f) => f.cwe === 'CWE-942')).toBe(true);
    expect(result.patches.every((p) => p.verified)).toBe(true);
    expect(result.verification.hallucinationFlags).toBe(0);
    expect(result.verification.sarifReport.version).toBe('2.1.0');
    for (const aid of ['planner', 'recon', 'security', 'architect', 'verifier'] as const) {
      expect(result.nodes[aid].handoffPayload).toBeDefined();
    }
  });

  it('3. audits Docker & Nginx pre-deploy scenario (root user, :latest, 0.0.0.0:9229 debugger, AWS key)', async () => {
    const result = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'k8s-docker-predeploy',
    });
    expect(result.findings.some((f) => f.cwe === 'CWE-489')).toBe(true);
    expect(result.findings.some((f) => f.cwe === 'CWE-250')).toBe(true);
    expect(result.findings.some((f) => f.cwe === 'CWE-829')).toBe(true);
    expect(result.patches.some((p) => p.targetFile === 'Dockerfile')).toBe(true);
  });

  it('4. audits SaaS landing edge scenario (TTFB SLO, viewport, alt text, Nginx version disclosure)', async () => {
    const result = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'saas-landing-vitals',
    });
    expect(result.findings.some((f) => f.category === 'PERFORMANCE')).toBe(true);
    expect(result.findings.some((f) => f.category === 'SEO_A11Y')).toBe(true);
    expect(result.verification.afterScore).toBeGreaterThan(result.verification.beforeScore);
  });

  it('5. trips circuit breaker under injected LLM HTTP 429 fault and recovers via deterministic fallback', async () => {
    const events: string[] = [];
    const result = await runAuditPipeline(
      {
        mode: 'scenario',
        scenarioId: 'k8s-docker-predeploy',
        faultInjection: 'llm_429',
      },
      (evt) => events.push(`${evt.type}:${evt.agentId || 'dag'}`)
    );

    expect(result.nodes.architect.usedFallback).toBe(true);
    expect(result.nodes.architect.circuitState).toBe('OPEN');
    expect(result.nodes.architect.attempts).toBe(3);
    expect(events).toContain('agent_retrying:architect');
    expect(events).toContain('agent_fallback:architect');
    expect(result.nodes.verifier.status).toBe('completed');
  });

  it('6. enforces AbortController timeout under injected LLM Timeout fault and recovers via fallback', async () => {
    const result = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'saas-landing-vitals',
      faultInjection: 'llm_timeout',
    });

    expect(result.nodes.architect.usedFallback).toBe(true);
    expect(result.nodes.architect.circuitState).toBe('OPEN');
    expect(result.nodes.architect.error).toContain('Timeout exceeded');
    expect(result.patches.length).toBeGreaterThanOrEqual(1);
    expect(result.nodes.verifier.status).toBe('completed');
  });

  it('7. auto-recovers from transient edge socket jitter via ReconAgent retry', async () => {
    const result = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'saas-landing-vitals',
      faultInjection: 'recon_jitter',
    });

    expect(result.nodes.recon.attempts).toBe(2);
    expect(result.nodes.recon.status).toBe('completed');
    expect(result.nodes.recon.usedFallback).toBe(false);
  });

  it('8. flags hallucinated finding citations and raw secret leaks in VerifierAgent anti-hallucination gate', async () => {
    const base = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'checkout-api-regression',
    });

    const syntheticLeak = ['sk', 'live', '51N9x8K2mPqR7vT4wXz9yAbCdEfGhIjKlMnOpQrStUvWxYz'].join('_');
    const poisonedPatch: RemediationPatch = {
      id: 'P-999',
      findingIds: ['F-999-HALLUCINATED'],
      title: 'Bad Hallucinated Patch',
      targetFile: 'server/bad.ts',
      priority: 'P0',
      effortMinutes: 5,
      rationale: 'Fake citation',
      unifiedDiff: `--- a/server/bad.ts\n+++ b/server/bad.ts\n+const k = "${syntheticLeak}";`,
      engine: 'llm',
    };

    const { verifiedPatches, verdict } = await runVerifierAgent(
      base.planner,
      base.recon,
      base.findings,
      [poisonedPatch]
    );

    expect(verdict.hallucinationFlags).toBe(1);
    expect(verifiedPatches[0].verified).toBe(false);
    expect(verdict.policyChecks.find((c) => c.rule.includes('Hallucinated'))?.passed).toBe(false);
    expect(verdict.policyChecks.find((c) => c.rule.includes('Raw Secrets'))?.passed).toBe(false);
  });

  it('9. proves closed-loop remediation: applies verified patches in sandbox and flips Gate FAIL -> PASS', async () => {
    const initial = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'checkout-api-regression',
    });
    expect(initial.verification.gateStatus).toBe('FAIL');
    expect(initial.findings.filter((f) => f.severity === 'CRITICAL').length).toBeGreaterThanOrEqual(3);

    const reaudit = await runSandboxPatchReaudit(initial);
    expect(reaudit.beforeGate).toBe('FAIL');
    expect(reaudit.afterGate).toBe('PASS');
    expect(reaudit.afterScore).toBeGreaterThanOrEqual(95);
    expect(reaudit.criticalResolved).toBeGreaterThanOrEqual(3);
    expect(reaudit.afterFindingsCount).toBeLessThan(reaudit.beforeFindingsCount);
  });

  it('10. validates GitHub repository slug normalization and detects supply-chain governance risks', async () => {
    expect(parseGitHubRepoSlug('https://github.com/ashurahen123/sentinel-mesh.git').fullName).toBe(
      'ashurahen123/sentinel-mesh'
    );
    expect(parseGitHubRepoSlug('expressjs/express').fullName).toBe('expressjs/express');
    expect(() => parseGitHubRepoSlug('not-a-valid-repo')).toThrow();

    const mockGhRecon: ReconTelemetry = {
      target: 'https://github.com/acme/demo',
      liveNetworkProbe: true,
      httpStatus: 200,
      protocol: 'GitHub REST API v3 (Live CORS)',
      ttfbMs: 120,
      totalBytes: 400,
      redirectChain: [],
      headers: {},
      domMetrics: {
        title: 'acme/demo',
        hasViewportMeta: true,
        hasDescriptionMeta: true,
        scriptCount: 0,
        inlineScriptCount: 0,
        imgCount: 0,
        imgMissingAlt: 0,
        h1Count: 1,
        formWithoutHttpsAction: 0,
      },
      tlsSummary: 'Live GitHub API',
      githubRepo: {
        fullName: 'acme/demo',
        htmlUrl: 'https://github.com/acme/demo',
        description: 'Demo',
        defaultBranch: 'main',
        stars: 12,
        openIssues: 1,
        licenseSpdx: null,
        topLevelFiles: ['.env', 'package.json'],
        inspectedFiles: [{ path: 'package.json', bytes: 120 }],
        hasSecurityMd: false,
        hasDependabot: false,
        hasCommittedEnv: true,
        packageJsonContent: JSON.stringify({ name: 'demo', dependencies: { lodash: '*', axios: 'latest' } }),
        extraConfigSnippets: [],
      },
    };

    const findings = await runSecurityAgent({ mode: 'github', githubRepo: 'acme/demo' }, mockGhRecon, '');
    expect(findings.some((f) => f.title.includes('.env'))).toBe(true);
    expect(findings.some((f) => f.title.includes('SECURITY.md'))).toBe(true);
    expect(findings.some((f) => f.title.includes('dependabot.yml'))).toBe(true);
    expect(findings.some((f) => f.title.includes('Unpinned'))).toBe(true);
  });

  it('11. maintains full parity in Browser Edge DAG runtime including Chaos LLM 429 failover', async () => {
    const res = await runBrowserAuditPipeline({
      mode: 'scenario',
      scenarioId: 'checkout-api-regression',
      faultInjection: 'llm_429',
    });
    expect(res.nodes.architect.usedFallback).toBe(true);
    expect(res.nodes.architect.circuitState).toBe('OPEN');
    expect(res.verification.hallucinationFlags).toBe(0);
    expect(res.nodes.verifier.handoffPayload).toBeDefined();
  });

  it('12. executes parallel static code pre-deploy gate mode cleanly', async () => {
    const res = await runAuditPipeline({
      mode: 'code',
      filename: 'Dockerfile',
      codeSnippet: 'FROM node:latest\nEXPOSE 3000 9229\nCMD ["node", "--inspect=0.0.0.0:9229", "index.js"]',
    });
    expect(res.findings.some((f) => f.cwe === 'CWE-489')).toBe(true);
    expect(res.patches.some((p) => p.targetFile === 'Dockerfile')).toBe(true);
    expect(res.verification.gateStatus).toBe('FAIL');
  });
});
