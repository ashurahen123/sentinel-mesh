import type { EnterpriseScenario } from '../shared/types.js';

const DEMO_STRIPE_SAMPLE = ['sk', 'live', '51N9x8K2mPqR7vT4wXz9yAbCdEfGhIjKlMnOpQrStUvWxYz'].join('_');
const DEMO_AWS_SAMPLE = ['AKIA', 'IOSFODNN7EXAMPLE12'].join('');

export const ENTERPRISE_SCENARIOS: EnterpriseScenario[] = [
  {
    id: 'checkout-api-regression',
    title: 'Checkout API Security & Latency Regression',
    subtitle: 'Wildcard CORS with credentials, leaked test Stripe key, SQL interpolation, missing CSP/HSTS',
    industry: 'FinTech / E-Commerce',
    severityTag: 'P0 CRITICAL',
    targetLabel: 'https://checkout.acme-pay.example/api/v2/charge',
    filename: 'server/checkout-gateway.ts',
    mockTtfbMs: 1480,
    mockHeaders: {
      server: 'Express/4.17.1',
      'x-powered-by': 'Express',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
      'content-type': 'text/html; charset=utf-8',
      'set-cookie': 'session_id=abc918273; Path=/',
    },
    mockHtml: `<!doctype html><html><head><title>Acme Checkout</title><script>window.__INIT__ = eval(location.hash.slice(1));</script></head><body><img src="/hero.png"><img src="/badge.png"><form action="http://checkout.acme-pay.example/submit"></form></body></html>`,
    codeSnippet: `import express from 'express';
import db from './db';

const app = express();
const STRIPE_KEY = "${DEMO_STRIPE_SAMPLE}";

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Credentials', 'true');
  next();
});

app.get('/api/v2/orders', async (req, res) => {
  const userId = req.query.userId;
  const rows = await db.query("SELECT * FROM orders WHERE user_id = '" + userId + "'");
  res.json({ rows, stripeReady: Boolean(STRIPE_KEY) });
});

app.post('/api/v2/render-promo', (req, res) => {
  const html = \`<div>\${req.body.bannerHtml}</div>\`;
  document.getElementById('promo')!.innerHTML = html;
  res.send(html);
});`,
  },
  {
    id: 'k8s-docker-predeploy',
    title: 'Production Dockerfile & Nginx Pre-Deploy Gate',
    subtitle: 'Container running as root, exposed debug port 0.0.0.0, embedded AWS key, unpinned base image',
    industry: 'Cloud Infrastructure / DevOps',
    severityTag: 'P0 HIGH RISK',
    targetLabel: 'deploy/production/Dockerfile + nginx.conf',
    filename: 'Dockerfile',
    mockTtfbMs: 620,
    mockHeaders: {
      server: 'nginx/1.18.0 (Ubuntu)',
      'content-type': 'text/html',
      'cache-control': 'no-cache',
    },
    mockHtml: `<!doctype html><html><head><title>Internal Admin Portal</title></head><body><h1>Admin</h1><h1>Ops</h1><script>console.log('debug')</script></body></html>`,
    codeSnippet: `FROM node:latest
WORKDIR /app
COPY . .
RUN npm install
ENV AWS_ACCESS_KEY_ID=${DEMO_AWS_SAMPLE}
ENV NODE_ENV=development
EXPOSE 3000 9229
CMD ["node", "--inspect=0.0.0.0:9229", "server.js"]`,
  },
  {
    id: 'saas-landing-vitals',
    title: 'SaaS Marketing Edge Performance & Hardening',
    subtitle: 'Missing HSTS/Frame protection, render-blocking scripts, missing viewport & SEO/a11y regressions',
    industry: 'B2B SaaS / Growth',
    severityTag: 'P1 MEDIUM-HIGH',
    targetLabel: 'https://cloudpulse-hq.example/',
    filename: 'nginx/site-edge.conf',
    mockTtfbMs: 1120,
    mockHeaders: {
      server: 'cloudflare-origin-nginx/1.22',
      'content-type': 'text/html; charset=utf-8',
      'x-powered-by': 'PHP/8.0.12',
    },
    mockHtml: `<!doctype html><html><head><title></title><script src="/heavy-analytics.js"></script><script src="/legacy-bundle.js"></script><script>window.track=1</script></head><body><img src="/banner.jpg"><img src="/logo.png"><img src="/chart.png"></body></html>`,
    codeSnippet: `server {
  listen 80;
  server_name cloudpulse-hq.example;
  server_tokens on;
  location / {
    proxy_pass http://127.0.0.1:4000;
  }
}`,
  },
];

export function getScenarioById(id?: string): EnterpriseScenario | undefined {
  return ENTERPRISE_SCENARIOS.find((s) => s.id === id);
}
