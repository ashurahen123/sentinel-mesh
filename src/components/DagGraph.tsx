import React from 'react';
import type { AgentId, AgentNodeTelemetry } from '../../shared/types.js';

interface DagGraphProps {
  nodes: Record<AgentId, AgentNodeTelemetry>;
  isRunning: boolean;
}

const POSITIONS: Record<AgentId, { x: number; y: number }> = {
  planner: { x: 105, y: 124 },
  recon: { x: 375, y: 58 },
  security: { x: 375, y: 190 },
  architect: { x: 655, y: 124 },
  verifier: { x: 925, y: 124 },
};

const SHORT_ROLES: Record<AgentId, string> = {
  planner: 'SSRF Scope & DAG Router',
  recon: 'HTTP / TLS / DOM Probe',
  security: 'Secrets & OWASP Scanner',
  architect: 'Hybrid LLM + Fallback',
  verifier: 'Anti-Hallucination Gate',
};

const EDGES: Array<{ from: AgentId; to: AgentId; label: string; dy?: number }> = [
  { from: 'planner', to: 'recon', label: 'SSRF-Safe Scope', dy: -10 },
  { from: 'planner', to: 'security', label: 'Threat Policy', dy: 14 },
  { from: 'recon', to: 'architect', label: 'HTTP / DOM', dy: -10 },
  { from: 'security', to: 'architect', label: 'CVSS Evidence', dy: 14 },
  { from: 'architect', to: 'verifier', label: 'Unified Diffs', dy: -12 },
];

function statusColors(status: AgentNodeTelemetry['status']) {
  switch (status) {
    case 'running':
      return { stroke: '#38bdf8', fill: 'rgba(14,165,233,0.16)', dot: '#38bdf8', badge: 'RUNNING' };
    case 'retrying':
      return { stroke: '#f59e0b', fill: 'rgba(245,158,11,0.18)', dot: '#f59e0b', badge: 'RETRYING' };
    case 'fallback':
      return { stroke: '#f97316', fill: 'rgba(249,115,22,0.18)', dot: '#f97316', badge: 'FALLBACK OK' };
    case 'completed':
      return { stroke: '#10b981', fill: 'rgba(16,185,129,0.14)', dot: '#10b981', badge: 'VERIFIED' };
    case 'failed':
      return { stroke: '#ef4444', fill: 'rgba(239,68,68,0.16)', dot: '#ef4444', badge: 'FAILED' };
    default:
      return { stroke: '#334155', fill: 'rgba(15,23,42,0.85)', dot: '#64748b', badge: 'IDLE' };
  }
}

export const DagGraph: React.FC<DagGraphProps> = ({ nodes, isRunning }) => {
  return (
    <div className="rounded-2xl border border-slate-800/90 bg-slate-900/60 p-4 backdrop-blur">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold tracking-wide text-slate-100 uppercase">
            Live Multi-Agent Execution DAG
          </h2>
          <p className="text-xs text-slate-400">
            Parallel tool fan-out, circuit-breaker retries, deterministic guardrail failover &amp; independent verification
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px] font-medium text-slate-400">
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-cyan-400" /> Active
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-amber-400" /> Retrying
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-orange-500" /> Circuit Fallback
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2 w-2 rounded-full bg-emerald-400" /> Verified
          </span>
        </div>
      </div>

      <div className="overflow-x-auto">
        <svg viewBox="0 0 1030 250" className="h-auto w-full min-w-[780px]">
          <defs>
            <marker id="arrow-idle" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
            </marker>
            <marker id="arrow-active" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8" />
            </marker>
            <marker id="arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
              <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
            </marker>
          </defs>

          {EDGES.map((edge) => {
            const p1 = POSITIONS[edge.from];
            const p2 = POSITIONS[edge.to];
            const fromNode = nodes[edge.from];
            const toNode = nodes[edge.to];
            const isFlowing =
              isRunning && (fromNode.status === 'running' || toNode.status === 'running' || toNode.status === 'retrying');
            const isDone =
              (fromNode.status === 'completed' || fromNode.status === 'fallback') &&
              (toNode.status === 'completed' || toNode.status === 'fallback');

            const x1 = p1.x + 88;
            const y1 = p1.y;
            const x2 = p2.x - 92;
            const y2 = p2.y;
            const cx = (x1 + x2) / 2;
            const ly = (y1 + y2) / 2 + (edge.dy ?? -10);
            const pillW = Math.max(76, edge.label.length * 6.2 + 12);

            return (
              <g key={`${edge.from}-${edge.to}`}>
                <path
                  d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                  fill="none"
                  stroke={isFlowing ? '#38bdf8' : isDone ? '#10b981' : '#334155'}
                  strokeWidth={isFlowing ? 2.6 : 2}
                  className={isFlowing ? 'dag-edge-active' : ''}
                  markerEnd={isFlowing ? 'url(#arrow-active)' : isDone ? 'url(#arrow-ok)' : 'url(#arrow-idle)'}
                />
                <rect
                  x={cx - pillW / 2}
                  y={ly - 10}
                  width={pillW}
                  height="15"
                  rx="4"
                  fill="#09101f"
                  stroke="#1e293b"
                  strokeWidth="0.8"
                />
                <text
                  x={cx}
                  y={ly + 1}
                  textAnchor="middle"
                  className="fill-slate-300 text-[9.5px] font-medium"
                >
                  {edge.label}
                </text>
              </g>
            );
          })}

          {(Object.keys(POSITIONS) as AgentId[]).map((id) => {
            const pos = POSITIONS[id];
            const node = nodes[id];
            const colors = statusColors(node.status);
            return (
              <g key={id} transform={`translate(${pos.x - 88}, ${pos.y - 44})`}>
                <rect
                  width="176"
                  height="88"
                  rx="14"
                  fill={colors.fill}
                  stroke={colors.stroke}
                  strokeWidth={node.status === 'running' || node.status === 'retrying' ? 2.2 : 1.4}
                />
                <circle cx="16" cy="20" r="4.5" fill={colors.dot} />
                <text x="27" y="24" className="fill-slate-100 text-[12px] font-bold">
                  {node.label}
                </text>
                <text x="12" y="42" className="fill-slate-400 text-[9.5px]">
                  {SHORT_ROLES[id]}
                </text>
                <text x="12" y="61" className="fill-slate-300 font-mono text-[10px] font-semibold">
                  {colors.badge} {node.latencyMs > 0 ? `· ${node.latencyMs}ms` : ''}
                </text>
                <text x="12" y="76" className="fill-slate-400 font-mono text-[9px]">
                  Try {node.attempts || 0}/{node.maxRetries + 1} · CB:{node.circuitState || 'CLOSED'}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
