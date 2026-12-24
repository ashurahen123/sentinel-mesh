import type { GitHubRepoTelemetry, ReconTelemetry } from '../../shared/types.js';

export function parseGitHubRepoSlug(raw: string): { owner: string; repo: string; fullName: string } {
  const cleaned = raw
    .trim()
    .replace(/^https?:\/\/(?:www\.)?github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');
  const parts = cleaned.split('/').filter(Boolean);
  if (parts.length < 2 || !/^[a-zA-Z0-9_.-]+$/.test(parts[0]) || !/^[a-zA-Z0-9_.-]+$/.test(parts[1])) {
    throw new Error(`Invalid GitHub repository "${raw}". Use format "owner/repo" or "https://github.com/owner/repo".`);
  }
  return { owner: parts[0], repo: parts[1], fullName: `${parts[0]}/${parts[1]}` };
}

async function fetchRawFile(owner: string, repo: string, branch: string, path: string, signal: AbortSignal): Promise<string | null> {
  const url = `https://raw.githubusercontent.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${encodeURIComponent(branch)}/${path}`;
  try {
    const res = await fetch(url, { signal });
    if (!res.ok) return null;
    const text = await res.text();
    return text.slice(0, 40_000);
  } catch {
    return null;
  }
}

export async function runLiveGitHubRecon(
  rawRepo: string,
  signal: AbortSignal
): Promise<{ telemetry: ReconTelemetry; rawHtml: string }> {
  const { owner, repo, fullName } = parseGitHubRepoSlug(rawRepo);
  const start = Date.now();
  const headers: Record<string, string> = { Accept: 'application/vnd.github+json' };

  const [metaRes, contentsRes, githubDirRes] = await Promise.all([
    fetch(`https://api.github.com/repos/${owner}/${repo}`, { headers, signal }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/contents`, { headers, signal }),
    fetch(`https://api.github.com/repos/${owner}/${repo}/contents/.github`, { headers, signal }).catch(() => null),
  ]);

  if (!metaRes.ok) {
    throw new Error(`GitHub API HTTP ${metaRes.status} for ${fullName} (verify repo exists and is public)`);
  }

  const meta = (await metaRes.json()) as {
    full_name?: string;
    html_url?: string;
    description?: string | null;
    default_branch?: string;
    stargazers_count?: number;
    open_issues_count?: number;
    license?: { spdx_id?: string | null } | null;
  };
  const defaultBranch = meta.default_branch || 'main';
  const topEntries = contentsRes.ok
    ? ((await contentsRes.json()) as Array<{ name?: string; type?: string; path?: string }>)
    : [];
  const githubDirEntries =
    githubDirRes && githubDirRes.ok
      ? ((await githubDirRes.json()) as Array<{ name?: string; path?: string }>)
      : [];

  const topNames = topEntries.map((e) => String(e.name || '')).filter(Boolean);
  const topLower = new Set(topNames.map((n) => n.toLowerCase()));
  const ghLower = new Set(githubDirEntries.map((e) => String(e.name || '').toLowerCase()));

  const hasSecurityMd = topLower.has('security.md') || ghLower.has('security.md');
  const hasDependabot = ghLower.has('dependabot.yml') || ghLower.has('dependabot.yaml');
  const hasCommittedEnv = topNames.some((n) => n === '.env' || n === '.env.production' || n === '.env.local');

  const candidatePaths: string[] = [];
  for (const name of topNames) {
    const low = name.toLowerCase();
    if (
      low === 'dockerfile' ||
      low === 'package.json' ||
      low === 'nginx.conf' ||
      low === 'docker-compose.yml' ||
      low === 'docker-compose.yaml' ||
      low === 'render.yaml' ||
      low === 'vercel.json' ||
      low === '.env'
    ) {
      candidatePaths.push(name);
    }
  }

  const fetched = await Promise.all(
    candidatePaths.slice(0, 6).map(async (p) => ({
      path: p,
      content: await fetchRawFile(owner, repo, defaultBranch, p, signal),
    }))
  );

  let dockerfileContent: string | undefined;
  let packageJsonContent: string | undefined;
  const extraConfigSnippets: Array<{ path: string; content: string }> = [];
  const inspectedFiles: Array<{ path: string; bytes: number }> = [];
  let totalBytes = 0;

  for (const f of fetched) {
    if (!f.content) continue;
    const len = f.content.length;
    totalBytes += len;
    inspectedFiles.push({ path: f.path, bytes: len });
    const low = f.path.toLowerCase();
    if (low === 'dockerfile') dockerfileContent = f.content;
    else if (low === 'package.json') packageJsonContent = f.content;
    else extraConfigSnippets.push({ path: f.path, content: f.content });
  }

  const ttfbMs = Date.now() - start;
  const ghTelemetry: GitHubRepoTelemetry = {
    fullName: meta.full_name || fullName,
    htmlUrl: meta.html_url || `https://github.com/${fullName}`,
    description: meta.description || 'Public GitHub Repository',
    defaultBranch,
    stars: Number(meta.stargazers_count || 0),
    openIssues: Number(meta.open_issues_count || 0),
    licenseSpdx: meta.license?.spdx_id || null,
    topLevelFiles: topNames.slice(0, 24),
    inspectedFiles,
    hasSecurityMd,
    hasDependabot,
    hasCommittedEnv,
    dockerfileContent,
    packageJsonContent,
    extraConfigSnippets,
  };

  return {
    rawHtml: '',
    telemetry: {
      target: ghTelemetry.htmlUrl,
      liveNetworkProbe: true,
      httpStatus: metaRes.status,
      protocol: 'GitHub REST API v3 (Live CORS)',
      ttfbMs,
      totalBytes,
      redirectChain: [ghTelemetry.htmlUrl],
      headers: {
        'x-github-repo': ghTelemetry.fullName,
        'x-default-branch': defaultBranch,
        'x-license-spdx': ghTelemetry.licenseSpdx || 'NONE',
        'x-stars': String(ghTelemetry.stars),
        'x-files-inspected': inspectedFiles.map((f) => f.path).join(', ') || 'metadata-only',
        'x-security-policy': hasSecurityMd ? 'present' : 'missing',
        'x-dependabot': hasDependabot ? 'configured' : 'missing',
      },
      domMetrics: {
        title: ghTelemetry.fullName,
        hasViewportMeta: true,
        hasDescriptionMeta: Boolean(meta.description),
        scriptCount: 0,
        inlineScriptCount: 0,
        imgCount: 0,
        imgMissingAlt: 0,
        h1Count: 1,
        formWithoutHttpsAction: 0,
      },
      tlsSummary: `Live GitHub API audit (${inspectedFiles.length} config/supply-chain artifact(s) fetched)`,
      githubRepo: ghTelemetry,
    },
  };
}
