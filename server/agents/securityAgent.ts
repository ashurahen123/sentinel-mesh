import type { AuditRequest, Finding, ReconTelemetry } from '../../shared/types.js';
import { getScenarioById } from '../scenarios.js';

function redactSecret(raw: string): string {
  if (raw.length <= 10) return '[REDACTED]';
  return `${raw.slice(0, 6)}...${raw.slice(-4)} (redacted)`;
}

export async function runSecurityAgent(
  req: AuditRequest,
  recon: ReconTelemetry,
  rawHtml: string
): Promise<Finding[]> {
  const findings: Finding[] = [];
  let idx = 0;
  const push = (item: Omit<Finding, 'id' | 'sourceAgent'>) => {
    idx += 1;
    findings.push({
      id: `F-${String(idx).padStart(3, '0')}`,
      sourceAgent: 'security',
      ...item,
    });
  };

  const scenario = req.mode === 'scenario' ? getScenarioById(req.scenarioId) || getScenarioById('checkout-api-regression') : undefined;
  const gh = recon.githubRepo;
  const ghCombinedCode = gh
    ? [gh.dockerfileContent || '', gh.packageJsonContent || '', ...gh.extraConfigSnippets.map((s) => s.content)]
        .filter(Boolean)
        .join('\n')
    : '';
  const sourceCode =
    req.mode === 'code'
      ? req.codeSnippet || ''
      : req.mode === 'github'
      ? ghCombinedCode
      : scenario?.codeSnippet || '';
  const codeLocation =
    req.mode === 'code'
      ? req.filename?.trim() || 'snippet'
      : req.mode === 'github'
      ? gh?.fullName || recon.target
      : scenario?.filename || recon.target;
  const headers = recon.headers || {};

  // 0. Live GitHub Supply-Chain & Governance Hygiene Checks
  if (gh) {
    if (gh.hasCommittedEnv) {
      push({
        category: 'SECRETS',
        severity: 'CRITICAL',
        cvssEstimate: 9.5,
        title: 'Committed Environment File (.env) Detected in Public Repository Root',
        evidence: `Found plaintext environment file in ${gh.fullName} top-level tree.`,
        location: `${gh.fullName}/.env`,
        impact: 'Publicly exposes production API keys, database URLs, and signing secrets to automated crawlers.',
        cwe: 'CWE-312',
      });
    }
    if (!gh.hasSecurityMd) {
      push({
        category: 'SUPPLY_CHAIN',
        severity: 'MEDIUM',
        cvssEstimate: 5.2,
        title: 'Missing Vulnerability Disclosure Policy (SECURITY.md)',
        evidence: `No SECURITY.md found in repository root or .github/ for ${gh.fullName}.`,
        location: `${gh.fullName}/SECURITY.md`,
        impact: 'Security researchers lack a private disclosure channel, increasing risk of uncoordinated zero-day reports.',
        cwe: 'CWE-1059',
      });
    }
    if (!gh.hasDependabot) {
      push({
        category: 'SUPPLY_CHAIN',
        severity: 'MEDIUM',
        cvssEstimate: 5.5,
        title: 'Missing Automated Dependency Update Configuration (dependabot.yml)',
        evidence: `.github/dependabot.yml not detected in ${gh.fullName}.`,
        location: `${gh.fullName}/.github/dependabot.yml`,
        impact: 'Transitive npm/container CVEs remain unpatched without automated supply-chain PR alerts.',
        cwe: 'CWE-1104',
      });
    }
    if (!gh.licenseSpdx) {
      push({
        category: 'SUPPLY_CHAIN',
        severity: 'LOW',
        cvssEstimate: 3.1,
        title: 'No Open-Source LICENSE File Detected',
        evidence: `GitHub API returned null license metadata for ${gh.fullName}.`,
        location: `${gh.fullName}/LICENSE`,
        impact: 'Creates legal ambiguity for enterprise adoption and automated license compliance gates.',
      });
    }
    if (gh.packageJsonContent) {
      try {
        const pkg = JSON.parse(gh.packageJsonContent) as {
          dependencies?: Record<string, string>;
          devDependencies?: Record<string, string>;
          scripts?: Record<string, string>;
          engines?: Record<string, string>;
        };
        const allDeps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
        const unpinned = Object.entries(allDeps).filter(([, v]) => v === '*' || v === 'latest' || v.startsWith('http://'));
        if (unpinned.length > 0) {
          push({
            category: 'SUPPLY_CHAIN',
            severity: 'HIGH',
            cvssEstimate: 7.5,
            title: `Unpinned / Wildcard npm Dependencies (${unpinned.length} package(s))`,
            evidence: `Unpinned ranges detected: ${unpinned.slice(0, 4).map(([k, v]) => `${k}@${v}`).join(', ')}`,
            location: `${gh.fullName}/package.json`,
            impact: 'Allows supply-chain hijacks or breaking major versions to slip silently into CI builds.',
            cwe: 'CWE-829',
          });
        }
        if (!pkg.scripts?.test) {
          push({
            category: 'RELIABILITY',
            severity: 'LOW',
            cvssEstimate: 3.4,
            title: 'No Automated Test Script Defined in package.json',
            evidence: 'package.json omits a `scripts.test` entry for CI verification.',
            location: `${gh.fullName}/package.json`,
            impact: 'Prevents automated regression gates from running before deployment.',
          });
        }
      } catch {
        // ignore malformed package.json
      }
    }
  }

  // 1. Secret Scanning (Code + HTML)
  const combinedSource = `${sourceCode}\n${rawHtml}`;
  const secretPatterns: Array<{ name: string; re: RegExp; cwe: string }> = [
    { name: 'Stripe Live Secret Key', re: /\bsk_live_[0-9a-zA-Z]{16,}\b/g, cwe: 'CWE-798' },
    { name: 'AWS Access Key ID', re: /\bAKIA[0-9A-Z]{16}\b/g, cwe: 'CWE-798' },
    { name: 'GitHub Personal Access Token', re: /\bghp_[0-9a-zA-Z]{20,}\b/g, cwe: 'CWE-798' },
    { name: 'OpenAI / Generic Secret Token', re: /\bsk-(?:proj-)?[0-9a-zA-Z_-]{24,}\b/g, cwe: 'CWE-798' },
    { name: 'PEM Private Key Material', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, cwe: 'CWE-321' },
  ];

  for (const pat of secretPatterns) {
    const match = pat.re.exec(combinedSource);
    if (match) {
      push({
        category: 'SECRETS',
        severity: 'CRITICAL',
        cvssEstimate: 9.6,
        title: `Hardcoded ${pat.name} Exposed`,
        evidence: `Detected credential pattern: ${redactSecret(match[0])}`,
        location: codeLocation,
        impact: 'Immediate full account compromise, unauthorized billing, or lateral production pivot if committed or served.',
        cwe: pat.cwe,
      });
    }
  }

  // 2. Wildcard CORS + Credentials (Headers or Code)
  const acao = (headers['access-control-allow-origin'] || '').trim();
  const acac = (headers['access-control-allow-credentials'] || '').trim().toLowerCase();
  const codeCorsWildcard =
    /Access-Control-Allow-Origin['"`\s,:]+['"`]\*['"`]/i.test(sourceCode) &&
    /Access-Control-Allow-Credentials['"`\s,:]+['"`]true['"`]/i.test(sourceCode);

  if ((acao === '*' && acac === 'true') || codeCorsWildcard) {
    push({
      category: 'SECURITY',
      severity: 'CRITICAL',
      cvssEstimate: 9.1,
      title: 'Wildcard CORS Combined With Credentials',
      evidence: 'Access-Control-Allow-Origin: * paired with Access-Control-Allow-Credentials: true',
      location: codeCorsWildcard ? codeLocation : `${recon.target} (HTTP Headers)`,
      impact: 'Allows arbitrary cross-origin sites to forge authenticated API calls and read sensitive user responses.',
      cwe: 'CWE-942',
    });
  }

  // 3. SQL String Concatenation / Injection Sink
  if (/(?:SELECT|INSERT|UPDATE|DELETE)[\s\S]{0,80}(?:\+\s*[a-zA-Z_$]|\$\{)/i.test(sourceCode)) {
    push({
      category: 'SECURITY',
      severity: 'CRITICAL',
      cvssEstimate: 9.3,
      title: 'Unsanitized SQL Query String Interpolation',
      evidence: 'Dynamic query concatenation detected inside SQL statement (`db.query("SELECT ... " + userInput)`).',
      location: codeLocation,
      impact: 'Attackers can extract, modify, or wipe arbitrary database tables via crafted query parameters.',
      cwe: 'CWE-89',
    });
  }

  // 4. DOM XSS / Dynamic eval() Sink
  if (/\beval\s*\(/i.test(combinedSource) || /\.innerHTML\s*=/i.test(combinedSource)) {
    push({
      category: 'SECURITY',
      severity: 'HIGH',
      cvssEstimate: 8.4,
      title: 'Unsafe Dynamic Execution / DOM XSS Sink (eval / innerHTML)',
      evidence: /\beval\s*\(/i.test(combinedSource)
        ? 'Direct `eval()` execution found on untrusted/runtime input.'
        : 'Unescaped `.innerHTML =` assignment found.',
      location: codeLocation,
      impact: 'Enables arbitrary JavaScript execution in victim browsers, session hijacking, and payment skimming.',
      cwe: 'CWE-79',
    });
  }

  // 5. Container / DevOps Pre-Deploy Risks (Dockerfile / Nginx)
  if (/^FROM\s+[^\s]+:latest\b/im.test(sourceCode)) {
    push({
      category: 'RELIABILITY',
      severity: 'MEDIUM',
      cvssEstimate: 5.8,
      title: 'Unpinned Mutable Container Base Image (:latest)',
      evidence: 'Dockerfile uses `FROM ...:latest` without a fixed version or SHA256 digest.',
      location: codeLocation,
      impact: 'Non-deterministic builds can silently introduce breaking runtime regressions or compromised upstream layers.',
      cwe: 'CWE-829',
    });
  }
  if (/^FROM\s+/im.test(sourceCode) && !/^USER\s+(?!root\b)\S+/im.test(sourceCode)) {
    push({
      category: 'SECURITY',
      severity: 'HIGH',
      cvssEstimate: 7.8,
      title: 'Container Executes as Privileged Root User',
      evidence: 'Dockerfile defines runtime stages without switching to a non-root `USER`.',
      location: codeLocation,
      impact: 'Increases blast radius of RCE flaws inside container workloads and violates CIS Docker benchmarks.',
      cwe: 'CWE-250',
    });
  }
  if (/--inspect(?:=0\.0\.0\.0)?(?::\d+)?|EXPOSE\s+.*\b9229\b/i.test(sourceCode)) {
    push({
      category: 'SECURITY',
      severity: 'CRITICAL',
      cvssEstimate: 9.4,
      title: 'Node.js Remote Debugger Exposed on All Interfaces (0.0.0.0:9229)',
      evidence: 'Detected `--inspect=0.0.0.0:9229` or exposed debug port 9229 in runtime command.',
      location: codeLocation,
      impact: 'Grants unauthenticated remote code execution to anyone able to reach port 9229.',
      cwe: 'CWE-489',
    });
  }
  if (/server_tokens\s+on\s*;/i.test(sourceCode) || /listen\s+80\s*;/i.test(sourceCode)) {
    push({
      category: 'SECURITY',
      severity: 'MEDIUM',
      cvssEstimate: 5.4,
      title: 'Nginx Plaintext Listener & Version Disclosure Enabled',
      evidence: 'Found `listen 80;` without HTTPS redirect or `server_tokens on;` in Nginx config.',
      location: codeLocation,
      impact: 'Exposes exact web server version to automated exploit scanners and permits cleartext HTTP downgrades.',
      cwe: 'CWE-200',
    });
  }

  // 6. Live / Simulated HTTP Security Headers Audit (skip for GitHub API metadata mode)
  const hasHttpSurface = !gh && (recon.liveNetworkProbe || Object.keys(headers).length > 0);
  if (hasHttpSurface) {
    if (!headers['content-security-policy']) {
      push({
        category: 'SECURITY',
        severity: 'HIGH',
        cvssEstimate: 7.4,
        title: 'Missing Content-Security-Policy (CSP) Header',
        evidence: 'Response headers omit `Content-Security-Policy`.',
        location: `${recon.target} (HTTP Headers)`,
        impact: 'Leaves users exposed to injected third-party scripts, data exfiltration, and clickjacking.',
        cwe: 'CWE-693',
      });
    }
    if (!headers['strict-transport-security']) {
      push({
        category: 'SECURITY',
        severity: 'HIGH',
        cvssEstimate: 7.1,
        title: 'Missing Strict-Transport-Security (HSTS) Header',
        evidence: 'Response headers omit `Strict-Transport-Security`.',
        location: `${recon.target} (HTTP Headers)`,
        impact: 'Permits SSL-stripping downgrade attacks on initial visits over untrusted networks.',
        cwe: 'CWE-319',
      });
    }
    if (!headers['x-content-type-options']) {
      push({
        category: 'SECURITY',
        severity: 'MEDIUM',
        cvssEstimate: 5.3,
        title: 'Missing X-Content-Type-Options: nosniff',
        evidence: 'Response headers omit `X-Content-Type-Options`.',
        location: `${recon.target} (HTTP Headers)`,
        impact: 'Browsers may MIME-sniff untrusted payloads into executable script contexts.',
        cwe: 'CWE-16',
      });
    }
    if (!headers['x-frame-options'] && !(headers['content-security-policy'] || '').includes('frame-ancestors')) {
      push({
        category: 'SECURITY',
        severity: 'MEDIUM',
        cvssEstimate: 5.4,
        title: 'Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)',
        evidence: 'Neither `X-Frame-Options` nor CSP `frame-ancestors` directive is present.',
        location: `${recon.target} (HTTP Headers)`,
        impact: 'Attackers can embed sensitive actions inside transparent iframes to hijack clicks.',
        cwe: 'CWE-1021',
      });
    }
    if (headers['x-powered-by'] || (headers['server'] && /\d+\.\d+/.test(headers['server']))) {
      push({
        category: 'SECURITY',
        severity: 'LOW',
        cvssEstimate: 3.7,
        title: 'Server Technology Fingerprinting Leak',
        evidence: `Disclosed header(s): ${[
          headers['server'] ? `server=${headers['server']}` : '',
          headers['x-powered-by'] ? `x-powered-by=${headers['x-powered-by']}` : '',
        ]
          .filter(Boolean)
          .join(', ')}`,
        location: `${recon.target} (HTTP Headers)`,
        impact: 'Helps attackers target known CVE versions immediately without guesswork.',
        cwe: 'CWE-200',
      });
    }

    const cookie = headers['set-cookie'] || '';
    if (cookie && (!/httponly/i.test(cookie) || !/secure/i.test(cookie) || !/samesite/i.test(cookie))) {
      push({
        category: 'SECURITY',
        severity: 'HIGH',
        cvssEstimate: 7.5,
        title: 'Session Cookie Missing HttpOnly / Secure / SameSite Flags',
        evidence: `Set-Cookie observed without full hardening flags: ${cookie.slice(0, 64)}`,
        location: `${recon.target} (Set-Cookie)`,
        impact: 'Exposed to XSS cookie theft, plaintext interception, and CSRF attacks.',
        cwe: 'CWE-614',
      });
    }
  }

  // 7. Performance, Transport & DOM/Accessibility Telemetry Findings
  if (recon.ttfbMs > 800) {
    push({
      category: 'PERFORMANCE',
      severity: recon.ttfbMs > 1200 ? 'HIGH' : 'MEDIUM',
      cvssEstimate: recon.ttfbMs > 1200 ? 6.8 : 5.0,
      title: `Elevated Origin TTFB Latency (${recon.ttfbMs}ms > 800ms SLO)`,
      evidence: `Measured Time-to-First-Byte = ${recon.ttfbMs}ms (${recon.totalBytes} bytes transferred).`,
      location: recon.target,
      impact: 'Degrades Core Web Vitals (LCP), increases checkout bounce rates, and lowers search ranking.',
    });
  }

  if (recon.domMetrics.formWithoutHttpsAction > 0) {
    push({
      category: 'SECURITY',
      severity: 'HIGH',
      cvssEstimate: 7.6,
      title: 'HTML Form Submits Over Unencrypted HTTP Action',
      evidence: `Detected ${recon.domMetrics.formWithoutHttpsAction} <form action="http://..."> element(s).`,
      location: `${recon.target} (DOM)`,
      impact: 'Form inputs can be intercepted or tampered with in transit even if loaded over HTTPS.',
      cwe: 'CWE-319',
    });
  }

  if (rawHtml && !recon.domMetrics.hasViewportMeta) {
    push({
      category: 'SEO_A11Y',
      severity: 'MEDIUM',
      cvssEstimate: 4.2,
      title: 'Missing Responsive Viewport Meta Tag',
      evidence: 'HTML <head> lacks `<meta name="viewport" content="width=device-width, initial-scale=1">`.',
      location: `${recon.target} (DOM)`,
      impact: 'Causes broken mobile scaling and fails Google mobile-first usability checks.',
    });
  }

  if (rawHtml && recon.domMetrics.imgMissingAlt > 0) {
    push({
      category: 'SEO_A11Y',
      severity: 'LOW',
      cvssEstimate: 3.1,
      title: `${recon.domMetrics.imgMissingAlt} Image Element(s) Missing Accessibility Alt Text`,
      evidence: `${recon.domMetrics.imgMissingAlt}/${recon.domMetrics.imgCount} <img> tags have no descriptive alt attribute.`,
      location: `${recon.target} (DOM)`,
      impact: 'Violates WCAG 2.1 Level A accessibility compliance and weakens image SEO indexing.',
    });
  }

  if (rawHtml && !recon.domMetrics.title) {
    push({
      category: 'SEO_A11Y',
      severity: 'LOW',
      cvssEstimate: 2.8,
      title: 'Empty or Missing HTML Document <title>',
      evidence: 'Document head contains an empty `<title></title>` or omits title metadata.',
      location: `${recon.target} (DOM)`,
      impact: 'Impairs browser tab usability, screen readers, and search engine CTR.',
    });
  }

  // Sort strictly by CVSS descending
  findings.sort((a, b) => b.cvssEstimate - a.cvssEstimate);
  return findings;
}
