import { describe, expect, it } from 'vitest';
import { isPrivateOrBlockedHost, validatePublicTargetUrl } from '../server/agents/plannerAgent.js';
import { runVerifierAgent } from '../server/agents/verifierAgent.js';
import { runAuditPipeline } from '../server/orchestrator/runPipeline.js';
import type { RemediationPatch } from '../shared/types.js';

describe('SentinelMesh Multi-Agent Orchestrator & Guardrails', () => {
  it('blocks SSRF targets across loopback, RFC1918, IPv6, and cloud metadata IPs', () => {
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

  it('detects secrets, SQLi, wildcard CORS+credentials, and elevates posture score via verified patches', async () => {
    const result = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'checkout-api-regression',
      faultInjection: 'none',
    });

    expect(result.findings.length).toBeGreaterThanOrEqual(5);
    expect(result.findings.some((f) => f.category === 'SECRETS')).toBe(true);
    expect(result.findings.some((f) => f.cwe === 'CWE-89')).toBe(true);
    expect(result.findings.some((f) => f.cwe === 'CWE-942')).toBe(true);
    expect(result.patches.length).toBeGreaterThanOrEqual(3);
    expect(result.patches.every((p) => p.verified)).toBe(true);
    expect(result.verification.hallucinationFlags).toBe(0);
    expect(result.verification.afterScore).toBeGreaterThan(result.verification.beforeScore);
    expect(result.verification.sarifReport.version).toBe('2.1.0');
  });

  it('trips circuit breaker under injected LLM HTTP 429 fault and recovers via deterministic fallback without failing pipeline', async () => {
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
    expect(result.nodes.architect.attempts).toBe(3); // 1 initial + 2 retries
    expect(events).toContain('agent_retrying:architect');
    expect(events).toContain('agent_fallback:architect');
    expect(result.patches.length).toBeGreaterThanOrEqual(2);
    expect(result.nodes.verifier.status).toBe('completed');
  });

  it('auto-recovers from transient edge socket jitter via ReconAgent retry', async () => {
    const result = await runAuditPipeline({
      mode: 'scenario',
      scenarioId: 'saas-landing-vitals',
      faultInjection: 'recon_jitter',
    });

    expect(result.nodes.recon.attempts).toBe(2);
    expect(result.nodes.recon.status).toBe('completed');
    expect(result.nodes.recon.usedFallback).toBe(false);
  });

  it('flags hallucinated finding citations and secret leaks in VerifierAgent anti-hallucination gate', async () => {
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
});
