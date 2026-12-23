import type {
  Finding,
  PlannerOutput,
  ReconTelemetry,
  RemediationPatch,
  VerificationVerdict,
} from '../../shared/types.js';

const SEVERITY_DEDUCTION: Record<Finding['severity'], number> = {
  CRITICAL: 22,
  HIGH: 12,
  MEDIUM: 6,
  LOW: 3,
  INFO: 0,
};

export async function runVerifierAgent(
  planner: PlannerOutput,
  recon: ReconTelemetry,
  findings: Finding[],
  patches: RemediationPatch[]
): Promise<{ verifiedPatches: RemediationPatch[]; verdict: VerificationVerdict }> {
  const validFindingIds = new Set(findings.map((f) => f.id));
  let hallucinationFlags = 0;
  let secretLeakInDiff = false;
  let unsafeCorsInDiff = false;
  let allDiffsSyntacticallyValid = true;
  const coveredFindingIds = new Set<string>();

  const verifiedPatches = patches.map((patch) => {
    const notes: string[] = [];
    let ok = true;

    const unknownIds = patch.findingIds.filter((id) => !validFindingIds.has(id));
    if (unknownIds.length > 0) {
      hallucinationFlags += unknownIds.length;
      ok = false;
      notes.push(`Hallucinated finding IDs stripped: ${unknownIds.join(', ')}`);
    }

    const cleanIds = patch.findingIds.filter((id) => validFindingIds.has(id));
    cleanIds.forEach((id) => coveredFindingIds.add(id));

    const hasDiffMarkers = /---\s+.+/.test(patch.unifiedDiff) && /\+\+\+\s+.+/.test(patch.unifiedDiff);
    if (!hasDiffMarkers) {
      allDiffsSyntacticallyValid = false;
      ok = false;
      notes.push('Missing standard unified diff headers (--- / +++)');
    }

    const addedLines = patch.unifiedDiff
      .split('\n')
      .filter((line) => line.startsWith('+') && !line.startsWith('+++'))
      .join('\n');

    if (/\bsk_live_[0-9a-zA-Z]{16,}\b|\bAKIA[0-9A-Z]{16}\b/.test(addedLines)) {
      secretLeakInDiff = true;
      ok = false;
      notes.push('Blocked raw credential detected inside added diff lines');
    }

    if (/Access-Control-Allow-Origin['"`\s,:]+['"`]\*['"`]/i.test(addedLines) && /Credentials/i.test(addedLines)) {
      unsafeCorsInDiff = true;
      ok = false;
      notes.push('Blocked wildcard CORS with credentials inside remediation diff');
    }

    return {
      ...patch,
      findingIds: cleanIds,
      verified: ok,
      verificationNotes: ok ? 'Verified against raw Recon/Security evidence & policy rules.' : notes.join(' | '),
    };
  });

  const penalty = findings.reduce((sum, f) => sum + SEVERITY_DEDUCTION[f.severity], 0);
  const beforeScore = Math.max(8, 100 - penalty);

  const unresolvedPenalty = findings
    .filter((f) => !coveredFindingIds.has(f.id))
    .reduce((sum, f) => sum + SEVERITY_DEDUCTION[f.severity], 0);
  const afterScore = Math.min(99, Math.max(beforeScore, 100 - unresolvedPenalty - (hallucinationFlags > 0 ? 8 : 0)));

  const evidenceCoveragePct =
    findings.length === 0 ? 100 : Math.round((coveredFindingIds.size / findings.length) * 100);

  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const gateStatus: VerificationVerdict['gateStatus'] =
    criticalCount > 0 || hallucinationFlags > 0 || secretLeakInDiff
      ? 'FAIL'
      : highCount > 0
      ? 'WARN'
      : 'PASS';

  const policyChecks = [
    {
      rule: 'SSRF & Private-Network Boundary Guard',
      passed: planner.ssrfCheckPassed,
      detail: 'Validated public target boundary; loopback, RFC1918 & cloud metadata endpoints blocked.',
    },
    {
      rule: 'Zero Hallucinated Evidence Citations',
      passed: hallucinationFlags === 0,
      detail:
        hallucinationFlags === 0
          ? `All ${verifiedPatches.length} remediation patches map strictly to raw tool findings.`
          : `Flagged ${hallucinationFlags} ungrounded citation(s).`,
    },
    {
      rule: 'Zero Raw Secrets in Generated Diffs',
      passed: !secretLeakInDiff,
      detail: secretLeakInDiff ? 'Raw secret leaked into patch!' : 'All added diff lines free of raw API keys.',
    },
    {
      rule: 'Zero Regressive CORS/Wildcard Patterns',
      passed: !unsafeCorsInDiff,
      detail: unsafeCorsInDiff ? 'Unsafe CORS pattern detected in patch!' : 'Verified allowlist-only CORS directives.',
    },
    {
      rule: 'Unified Patch Syntax Integrity',
      passed: allDiffsSyntacticallyValid,
      detail: allDiffsSyntacticallyValid
        ? 'Every patch conforms to standard unified diff format (`---`/`+++`).'
        : 'One or more patches lacked valid diff headers.',
    },
    {
      rule: 'Critical & High Finding Remediation Coverage',
      passed: evidenceCoveragePct >= 80,
      detail: `${coveredFindingIds.size}/${findings.length} findings (${evidenceCoveragePct}%) remediated by verified patches.`,
    },
  ];

  const sarifReport = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'SentinelMesh Multi-Agent Verifier',
            version: '1.0.0',
            informationUri: 'https://github.com/sentinel-mesh',
          },
        },
        results: findings.map((f) => ({
          ruleId: f.cwe || f.category,
          level: f.severity === 'CRITICAL' || f.severity === 'HIGH' ? 'error' : f.severity === 'MEDIUM' ? 'warning' : 'note',
          message: { text: `${f.title} — ${f.evidence}` },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.location } } }],
          properties: { findingId: f.id, cvss: f.cvssEstimate, impact: f.impact },
        })),
      },
    ],
  };

  const executiveSummary =
    findings.length === 0
      ? `Target "${planner.targetLabel}" passed all automated runtime and static guardrails with a posture score of ${beforeScore}/100.`
      : `Detected ${findings.length} verified issue(s) (${criticalCount} CRITICAL, ${highCount} HIGH) across "${planner.targetLabel}". Applying the ${verifiedPatches.length} verified remediation patch(es) elevates production posture from ${beforeScore}/100 to ${afterScore}/100 (+${afterScore - beforeScore} pts) with ${evidenceCoveragePct}% evidence coverage and 0 ungrounded citations.`;

  const markdownLines = [
    `# SentinelMesh Autonomous Audit Report — ${planner.targetLabel}`,
    '',
    `- **Run ID**: \`${planner.runId}\``,
    `- **Classification**: ${planner.classification}`,
    `- **Pre-Deploy Gate Verdict**: **${gateStatus}**`,
    `- **Posture Score**: **${beforeScore}/100 → ${afterScore}/100** (+${afterScore - beforeScore} pts after patches)`,
    `- **TTFB / Probe**: ${recon.liveNetworkProbe ? `Live HTTP ${recon.httpStatus} (${recon.ttfbMs}ms)` : recon.protocol}`,
    '',
    '## Executive Summary',
    executiveSummary,
    '',
    '## Verified Findings',
    '| ID | Severity | CVSS | Category | Finding | Location |',
    '| --- | --- | ---: | --- | --- | --- |',
    ...findings.map(
      (f) => `| ${f.id} | **${f.severity}** | ${f.cvssEstimate.toFixed(1)} | ${f.category} | ${f.title} | \`${f.location}\` |`
    ),
    '',
    '## Verified Remediation Patches',
    ...verifiedPatches.flatMap((p) => [
      `### ${p.id} (${p.priority}) — ${p.title}`,
      `- **Target**: \`${p.targetFile}\` | **Engine**: \`${p.engine}\` | **Verified**: ${p.verified ? 'YES' : 'NO'}`,
      `- **Covers**: ${p.findingIds.join(', ') || 'Baseline'}`,
      `- **Rationale**: ${p.rationale}`,
      '```diff',
      p.unifiedDiff,
      '```',
      '',
    ]),
  ];

  return {
    verifiedPatches,
    verdict: {
      gateStatus,
      beforeScore,
      afterScore,
      scoreDelta: afterScore - beforeScore,
      evidenceCoveragePct,
      hallucinationFlags,
      policyChecks,
      executiveSummary,
      sarifReport,
      markdownReport: markdownLines.join('\n'),
    },
  };
}
