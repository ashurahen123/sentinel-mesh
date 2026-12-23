import type {
  AgentId,
  AgentNodeTelemetry,
  CircuitBreakerState,
  TraceEvent,
} from '../../shared/types.js';

export interface NodeExecutionOptions<T> {
  agentId: AgentId;
  label: string;
  role: string;
  timeoutMs: number;
  maxRetries: number;
  run: (attempt: number, signal: AbortSignal) => Promise<T>;
  fallback?: (lastError: Error) => Promise<T> | T;
}

export class CircuitBreaker {
  private failures = 0;
  private state: CircuitBreakerState = 'CLOSED';
  private readonly threshold: number;

  constructor(threshold = 2) {
    this.threshold = threshold;
  }

  getState(): CircuitBreakerState {
    return this.state;
  }

  recordSuccess(): void {
    this.failures = 0;
    this.state = 'CLOSED';
  }

  recordFailure(): CircuitBreakerState {
    this.failures += 1;
    if (this.failures >= this.threshold) {
      this.state = 'OPEN';
    } else {
      this.state = 'HALF_OPEN';
    }
    return this.state;
  }
}

export class DagOrchestrator {
  private seq = 0;
  public readonly nodes: Record<AgentId, AgentNodeTelemetry>;
  public readonly traceLog: TraceEvent[] = [];
  private readonly onEvent?: (event: TraceEvent) => void;

  constructor(onEvent?: (event: TraceEvent) => void) {
    this.onEvent = onEvent;
    this.nodes = {
      planner: this.initNode('planner', 'PlannerAgent', 'DAG Router & SSRF Scope Guard', 1),
      recon: this.initNode('recon', 'ReconAgent', 'Live HTTP/TLS/DOM Telemetry Probe', 2),
      security: this.initNode('security', 'SecurityAgent', 'Secrets, OWASP & AST Threat Hunter', 1),
      architect: this.initNode('architect', 'ArchitectAgent', 'Hybrid LLM + Policy Patch Synthesizer', 2),
      verifier: this.initNode('verifier', 'VerifierAgent', 'Anti-Hallucination & SARIF Gate', 1),
    };
  }

  private initNode(id: AgentId, label: string, role: string, maxRetries: number): AgentNodeTelemetry {
    return {
      id,
      label,
      role,
      status: 'idle',
      attempts: 0,
      maxRetries,
      latencyMs: 0,
      circuitState: 'CLOSED',
    };
  }

  public emit(
    type: TraceEvent['type'],
    message: string,
    agentId?: AgentId,
    payload?: unknown
  ): TraceEvent {
    this.seq += 1;
    const evt: TraceEvent = {
      seq: this.seq,
      timestamp: new Date().toISOString(),
      type,
      agentId,
      message,
      payload,
    };
    this.traceLog.push(evt);
    this.onEvent?.(evt);
    return evt;
  }

  public async executeNode<T>(opts: NodeExecutionOptions<T>): Promise<{
    data: T;
    usedFallback: boolean;
    telemetry: AgentNodeTelemetry;
  }> {
    const node = this.nodes[opts.agentId];
    const breaker = new CircuitBreaker(opts.maxRetries + 1);
    const start = Date.now();
    node.startedAt = new Date(start).toISOString();
    node.maxRetries = opts.maxRetries;
    node.status = 'running';
    node.attempts = 0;

    this.emit('agent_started', `${opts.label} started (${opts.role})`, opts.agentId, {
      timeoutMs: opts.timeoutMs,
      maxRetries: opts.maxRetries,
    });

    let lastError: Error = new Error('Unknown execution error');

    for (let attempt = 1; attempt <= opts.maxRetries + 1; attempt++) {
      node.attempts = attempt;
      if (attempt > 1) {
        const backoffMs = Math.min(350, 90 * Math.pow(2, attempt - 2));
        node.status = 'retrying';
        this.emit(
          'agent_retrying',
          `${opts.label} retry ${attempt - 1}/${opts.maxRetries} after ${backoffMs}ms backoff`,
          opts.agentId,
          { attempt, backoffMs, reason: lastError.message }
        );
        await sleep(backoffMs);
        node.status = 'running';
      }

      const controller = new AbortController();
      const timer = setTimeout(() => {
        controller.abort(new Error(`Timeout exceeded (${opts.timeoutMs}ms)`));
      }, opts.timeoutMs);

      try {
        const result = await Promise.race<T>([
          opts.run(attempt, controller.signal),
          new Promise<T>((_, reject) => {
            controller.signal.addEventListener('abort', () => {
              const reason = controller.signal.reason;
              reject(reason instanceof Error ? reason : new Error(String(reason || 'Aborted')));
            });
          }),
        ]);
        clearTimeout(timer);
        breaker.recordSuccess();
        node.circuitState = breaker.getState();
        node.status = 'completed';
        node.latencyMs = Date.now() - start;
        node.finishedAt = new Date().toISOString();
        node.usedFallback = false;
        this.emit(
          'agent_completed',
          `${opts.label} completed in ${node.latencyMs}ms (attempt ${attempt})`,
          opts.agentId,
          { latencyMs: node.latencyMs, attempts: attempt, circuitState: node.circuitState }
        );
        return { data: result, usedFallback: false, telemetry: node };
      } catch (err) {
        clearTimeout(timer);
        lastError = err instanceof Error ? err : new Error(String(err));
        node.circuitState = breaker.recordFailure();
      }
    }

    if (opts.fallback) {
      node.status = 'fallback';
      node.usedFallback = true;
      node.error = lastError.message;
      this.emit(
        'agent_fallback',
        `${opts.label} tripped circuit breaker (${node.circuitState}: ${lastError.message}) -> deterministic guardrail fallback engaged`,
        opts.agentId,
        { error: lastError.message, circuitState: node.circuitState }
      );
      const fallbackData = await opts.fallback(lastError);
      node.latencyMs = Date.now() - start;
      node.finishedAt = new Date().toISOString();
      this.emit(
        'agent_completed',
        `${opts.label} recovered via verified guardrail fallback in ${node.latencyMs}ms`,
        opts.agentId,
        { latencyMs: node.latencyMs, usedFallback: true, circuitState: node.circuitState }
      );
      return { data: fallbackData, usedFallback: true, telemetry: node };
    }

    node.status = 'failed';
    node.error = lastError.message;
    node.latencyMs = Date.now() - start;
    node.finishedAt = new Date().toISOString();
    this.emit('agent_failed', `${opts.label} failed: ${lastError.message}`, opts.agentId, {
      error: lastError.message,
    });
    throw lastError;
  }
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
