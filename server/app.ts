import cors from 'cors';
import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { AuditRequest, AuditRunResult } from '../shared/types.js';
import { runSandboxPatchReaudit } from './agents/sandboxReaudit.js';
import { runAuditPipeline } from './orchestrator/runPipeline.js';
import { ENTERPRISE_SCENARIOS } from './scenarios.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const projectRoot = fs.existsSync(path.resolve(__dirname, '../../dist'))
  ? path.resolve(__dirname, '../..')
  : path.resolve(__dirname, '..');

export const app = express();
app.use(cors());
app.use(express.json({ limit: '512kb' }));

const runHistory: AuditRunResult[] = [];
const MAX_HISTORY = 20;

function saveRun(result: AuditRunResult) {
  runHistory.unshift(result);
  if (runHistory.length > MAX_HISTORY) {
    runHistory.length = MAX_HISTORY;
  }
}

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'SentinelMesh Multi-Agent Orchestrator',
    version: '1.0.0',
    runtime: process.env.VERCEL ? 'vercel-serverless' : 'node-server',
    llmConfigured: Boolean(process.env.OPENAI_API_KEY || process.env.GEMINI_API_KEY),
    storedRuns: runHistory.length,
    timestamp: new Date().toISOString(),
  });
});

app.get('/api/scenarios', (_req, res) => {
  res.json({ scenarios: ENTERPRISE_SCENARIOS });
});

app.get('/api/runs', (_req, res) => {
  res.json({
    runs: runHistory.map((r) => ({
      runId: r.runId,
      createdAt: r.createdAt,
      mode: r.mode,
      targetLabel: r.targetLabel,
      faultInjection: r.faultInjection,
      totalDurationMs: r.totalDurationMs,
      gateStatus: r.verification.gateStatus,
      beforeScore: r.verification.beforeScore,
      afterScore: r.verification.afterScore,
      findingCount: r.findings.length,
      patchCount: r.patches.length,
    })),
  });
});

app.get('/api/runs/:runId', (req, res) => {
  const found = runHistory.find((r) => r.runId === req.params.runId);
  if (!found) {
    return res.status(404).json({ error: 'Run not found' });
  }
  return res.json(found);
});

app.post('/api/audit/reaudit', async (req, res) => {
  try {
    const body = req.body as AuditRunResult;
    const reaudit = await runSandboxPatchReaudit(body);
    return res.json(reaudit);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(400).json({ error: msg });
  }
});

app.post('/api/audit/run', async (req, res) => {
  try {
    const body = req.body as AuditRequest;
    const result = await runAuditPipeline(body);
    saveRun(result);
    return res.json(result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return res.status(400).json({ error: msg });
  }
});

app.post('/api/audit/stream', async (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
  res.setHeader('Cache-Control', 'no-cache, no-transform');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  const sendSse = (event: string, data: unknown) => {
    res.write(`event: ${event}\n`);
    res.write(`data: ${JSON.stringify(data)}\n\n`);
  };

  try {
    const body = req.body as AuditRequest;
    const result = await runAuditPipeline(body, (evt) => {
      sendSse('trace', evt);
    });
    saveRun(result);
    sendSse('result', result);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    sendSse('error', { message: msg });
  } finally {
    res.end();
  }
});

// Serve production Vite static build when running as standalone Node server (non-Vercel)
if (!process.env.VERCEL) {
  const distDir = path.join(projectRoot, 'dist');
  if (fs.existsSync(distDir)) {
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }
}

export default app;
