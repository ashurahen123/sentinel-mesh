import dns from 'node:dns/promises';
import type { AuditRequest, ReconTelemetry } from '../../shared/types.js';
import { getScenarioById } from '../scenarios.js';
import { runLiveGitHubRecon } from './githubRecon.js';
import { isPrivateOrBlockedHost, validatePublicTargetUrl } from './plannerAgent.js';

export function parseDomMetrics(html: string): ReconTelemetry['domMetrics'] {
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

export async function runReconAgent(
  req: AuditRequest,
  attempt: number,
  signal: AbortSignal
): Promise<{ telemetry: ReconTelemetry; rawHtml: string }> {
  if (req.faultInjection === 'recon_jitter' && attempt === 1) {
    throw new Error('Injected transient edge socket timeout (simulated jitter)');
  }

  if (req.mode === 'github') {
    return runLiveGitHubRecon(req.githubRepo || '', signal);
  }

  if (req.mode === 'scenario') {
    const scenario = getScenarioById(req.scenarioId) || getScenarioById('checkout-api-regression')!;
    return {
      rawHtml: scenario.mockHtml,
      telemetry: {
        target: scenario.targetLabel,
        liveNetworkProbe: false,
        httpStatus: 200,
        protocol: scenario.targetLabel.startsWith('https') ? 'HTTPS/TLS 1.3' : 'Edge Config',
        ttfbMs: scenario.mockTtfbMs,
        totalBytes: Buffer.byteLength(scenario.mockHtml, 'utf-8'),
        redirectChain: [scenario.targetLabel],
        headers: scenario.mockHeaders,
        domMetrics: parseDomMetrics(scenario.mockHtml),
        tlsSummary: scenario.targetLabel.startsWith('https')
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
        totalBytes: Buffer.byteLength(snippet, 'utf-8'),
        redirectChain: [],
        headers: {},
        domMetrics: parseDomMetrics(simulatedHtml),
        tlsSummary: 'Static artifact mode (network probe bypassed by planner)',
      },
    };
  }

  // Live SSRF-Hardened Real HTTP/HTTPS Probe
  const target = validatePublicTargetUrl(req.targetUrl || '');
  try {
    const resolved = await dns.lookup(target.hostname, { all: true });
    for (const entry of resolved) {
      const check = isPrivateOrBlockedHost(entry.address);
      if (check.blocked) {
        throw new Error(check.reason || `DNS resolved to blocked IP ${entry.address}`);
      }
    }
  } catch (err) {
    if (err instanceof Error && err.message.includes('SSRF guard')) {
      throw err;
    }
    // Proceed to fetch so fetch surfaces exact DNS/network error cleanly
  }

  const start = Date.now();
  const res = await fetch(target.toString(), {
    method: 'GET',
    redirect: 'follow',
    signal,
    headers: {
      'User-Agent': 'SentinelMesh-AuditAgent/1.0 (+https://github.com/sentinel-mesh)',
      Accept: 'text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8',
    },
  });
  const ttfbMs = Date.now() - start;
  const text = (await res.text()).slice(0, 120_000);

  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });

  const finalUrl = res.url || target.toString();
  const redirectChain = finalUrl !== target.toString() ? [target.toString(), finalUrl] : [finalUrl];

  return {
    rawHtml: text,
    telemetry: {
      target: finalUrl,
      liveNetworkProbe: true,
      httpStatus: res.status,
      protocol: finalUrl.startsWith('https://') ? 'HTTPS' : 'HTTP (Unencrypted)',
      ttfbMs,
      totalBytes: Buffer.byteLength(text, 'utf-8'),
      redirectChain,
      headers,
      domMetrics: parseDomMetrics(text),
      tlsSummary: finalUrl.startsWith('https://')
        ? headers['strict-transport-security']
          ? 'HTTPS + HSTS Active'
          : 'HTTPS Active (Missing HSTS header)'
        : 'Unencrypted HTTP transport',
    },
  };
}
