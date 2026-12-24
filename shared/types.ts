export type AuditMode = 'github' | 'scenario' | 'url' | 'code';

export type FaultInjectionMode = 'none' | 'llm_429' | 'llm_timeout' | 'recon_jitter';

export type AgentId = 'planner' | 'recon' | 'security' | 'architect' | 'verifier';

export type AgentStatus =
  | 'idle'
  | 'running'
  | 'retrying'
  | 'fallback'
  | 'completed'
  | 'failed';

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

export type CircuitBreakerState = 'CLOSED' | 'HALF_OPEN' | 'OPEN';

export interface LlmConfigInput {
  provider: 'auto' | 'openai' | 'gemini' | 'deterministic';
  apiKey?: string;
  model?: string;
  baseUrl?: string;
}

export interface AuditRequest {
  mode: AuditMode;
  githubRepo?: string;
  targetUrl?: string;
  codeSnippet?: string;
  filename?: string;
  scenarioId?: string;
  faultInjection?: FaultInjectionMode;
  llm?: LlmConfigInput;
}

export interface DagEdge {
  from: AgentId;
  to: AgentId;
  label: string;
}

export interface AgentNodeTelemetry {
  id: AgentId;
  label: string;
  role: string;
  status: AgentStatus;
  attempts: number;
  maxRetries: number;
  latencyMs: number;
  startedAt?: string;
  finishedAt?: string;
  usedFallback?: boolean;
  circuitState?: CircuitBreakerState;
  summary?: string;
  error?: string;
  handoffPayload?: Record<string, unknown>;
}

export interface Finding {
  id: string;
  sourceAgent: AgentId;
  category: 'SECURITY' | 'PERFORMANCE' | 'RELIABILITY' | 'SEO_A11Y' | 'SECRETS' | 'SUPPLY_CHAIN';
  severity: Severity;
  cvssEstimate: number;
  title: string;
  evidence: string;
  location: string;
  impact: string;
  cwe?: string;
}

export interface RemediationPatch {
  id: string;
  findingIds: string[];
  title: string;
  targetFile: string;
  priority: 'P0' | 'P1' | 'P2';
  effortMinutes: number;
  rationale: string;
  unifiedDiff: string;
  engine: 'llm' | 'deterministic-fallback';
  verified?: boolean;
  verificationNotes?: string;
}

export interface GitHubRepoTelemetry {
  fullName: string;
  htmlUrl: string;
  description: string;
  defaultBranch: string;
  stars: number;
  openIssues: number;
  licenseSpdx: string | null;
  topLevelFiles: string[];
  inspectedFiles: Array<{ path: string; bytes: number }>;
  hasSecurityMd: boolean;
  hasDependabot: boolean;
  hasCommittedEnv: boolean;
  dockerfileContent?: string;
  packageJsonContent?: string;
  extraConfigSnippets: Array<{ path: string; content: string }>;
}

export interface ReconTelemetry {
  target: string;
  liveNetworkProbe: boolean;
  httpStatus: number;
  protocol: string;
  ttfbMs: number;
  totalBytes: number;
  redirectChain: string[];
  headers: Record<string, string>;
  domMetrics: {
    title: string;
    hasViewportMeta: boolean;
    hasDescriptionMeta: boolean;
    scriptCount: number;
    inlineScriptCount: number;
    imgCount: number;
    imgMissingAlt: number;
    h1Count: number;
    formWithoutHttpsAction: number;
  };
  tlsSummary: string;
  githubRepo?: GitHubRepoTelemetry;
}

export interface PlannerOutput {
  runId: string;
  targetLabel: string;
  classification: string;
  ssrfCheckPassed: boolean;
  executionPlan: string[];
  edges: DagEdge[];
  budgets: Record<AgentId, { timeoutMs: number; maxRetries: number }>;
}

export interface VerificationVerdict {
  gateStatus: 'PASS' | 'WARN' | 'FAIL';
  beforeScore: number;
  afterScore: number;
  scoreDelta: number;
  evidenceCoveragePct: number;
  hallucinationFlags: number;
  policyChecks: Array<{
    rule: string;
    passed: boolean;
    detail: string;
  }>;
  executiveSummary: string;
  sarifReport: Record<string, unknown>;
  markdownReport: string;
}

export interface SandboxReauditResult {
  executedAt: string;
  beforeGate: VerificationVerdict['gateStatus'];
  afterGate: VerificationVerdict['gateStatus'];
  beforeScore: number;
  afterScore: number;
  beforeFindingsCount: number;
  afterFindingsCount: number;
  criticalResolved: number;
  highResolved: number;
  remainingFindings: Finding[];
  remediatedArtifactPreview: string;
  proofSummary: string;
}

export interface AuditRunResult {
  runId: string;
  createdAt: string;
  mode: AuditMode;
  targetLabel: string;
  faultInjection: FaultInjectionMode;
  totalDurationMs: number;
  nodes: Record<AgentId, AgentNodeTelemetry>;
  edges: DagEdge[];
  planner: PlannerOutput;
  recon: ReconTelemetry;
  findings: Finding[];
  patches: RemediationPatch[];
  verification: VerificationVerdict;
  traceLog: TraceEvent[];
}

export interface TraceEvent {
  seq: number;
  timestamp: string;
  type:
    | 'run_started'
    | 'agent_started'
    | 'agent_retrying'
    | 'agent_fallback'
    | 'agent_completed'
    | 'agent_failed'
    | 'finding_detected'
    | 'run_completed'
    | 'run_error';
  agentId?: AgentId;
  message: string;
  payload?: unknown;
}

export interface EnterpriseScenario {
  id: string;
  title: string;
  subtitle: string;
  industry: string;
  severityTag: string;
  targetLabel: string;
  filename: string;
  mockHeaders: Record<string, string>;
  mockTtfbMs: number;
  mockHtml: string;
  codeSnippet: string;
}
