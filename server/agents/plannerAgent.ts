import crypto from 'node:crypto';
import net from 'node:net';
import type { AuditRequest, DagEdge, PlannerOutput } from '../../shared/types.js';
import { getScenarioById } from '../scenarios.js';
import { parseGitHubRepoSlug } from './githubRecon.js';

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
]);

export function isPrivateOrBlockedHost(hostname: string): { blocked: boolean; reason?: string } {
  const host = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return { blocked: true, reason: 'Empty hostname' };
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith('.local') || host.endsWith('.internal')) {
    return { blocked: true, reason: `SSRF guard blocked internal hostname: ${host}` };
  }

  const ipType = net.isIP(host);
  if (ipType === 4) {
    const parts = host.split('.').map(Number);
    if (
      parts[0] === 10 ||
      parts[0] === 127 ||
      parts[0] === 0 ||
      (parts[0] === 169 && parts[1] === 254) ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168) ||
      (parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127)
    ) {
      return { blocked: true, reason: `SSRF guard blocked private/reserved IPv4: ${host}` };
    }
  } else if (ipType === 6) {
    if (
      host === '::1' ||
      host === '::' ||
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe80') ||
      host.startsWith('::ffff:127.') ||
      host.startsWith('::ffff:10.') ||
      host.startsWith('::ffff:192.168.') ||
      host.startsWith('::ffff:169.254.')
    ) {
      return { blocked: true, reason: `SSRF guard blocked private/loopback IPv6: ${host}` };
    }
  }

  return { blocked: false };
}

export function validatePublicTargetUrl(rawUrl: string): URL {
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
  const check = isPrivateOrBlockedHost(parsed.hostname);
  if (check.blocked) {
    throw new Error(check.reason || 'Blocked target host');
  }
  return parsed;
}

export async function runPlannerAgent(req: AuditRequest): Promise<PlannerOutput> {
  const runId = `sm_${Date.now().toString(36)}_${crypto.randomBytes(3).toString('hex')}`;
  let targetLabel = '';
  let classification = '';
  let ssrfCheckPassed = true;

  if (req.mode === 'github') {
    if (!req.githubRepo?.trim()) {
      throw new Error('GitHub repository (e.g. "owner/repo") is required in Live GitHub Repo mode');
    }
    const parsed = parseGitHubRepoSlug(req.githubRepo);
    targetLabel = `https://github.com/${parsed.fullName}`;
    classification = `Live GitHub Repository Supply-Chain & Security Audit (${parsed.fullName})`;
  } else if (req.mode === 'url') {
    if (!req.targetUrl?.trim()) {
      throw new Error('Target URL is required in Live Public URL mode');
    }
    const validated = validatePublicTargetUrl(req.targetUrl);
    targetLabel = validated.toString();
    classification = 'Live Production Edge & Web Surface Audit (SSRF-Hardened)';
  } else if (req.mode === 'code') {
    if (!req.codeSnippet?.trim()) {
      throw new Error('Code or configuration snippet is required in Code/Config Audit mode');
    }
    targetLabel = req.filename?.trim() || 'pasted-production-config.ts';
    classification = 'Static Pre-Deploy Config, Secrets & Code Security Audit';
  } else {
    const scenario = getScenarioById(req.scenarioId) || getScenarioById('checkout-api-regression')!;
    targetLabel = scenario.targetLabel;
    classification = `Enterprise Incident Replay (${scenario.industry})`;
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
    ssrfCheckPassed,
    executionPlan: [
      '1. PlannerAgent validates scope & SSRF boundaries, then constructs parallel DAG',
      '2. ReconAgent & SecurityAgent fan out in parallel to collect live HTTP/DOM & static/secret evidence',
      '3. ArchitectAgent synthesizes root causes & unified patches with LLM + circuit-breaker fallback',
      '4. VerifierAgent independently validates zero hallucinated citations & emits SARIF + Gate Verdict',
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
}
