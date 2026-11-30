import type { DevSecOpsEnv } from './evaluate-pr';

export const LAB4_GITHUB_REPO = 'c2pig/0trust-lab-devsecops-gatekeeper';
const GITHUB_TIMEOUT_MS = 4000;

export interface DevSecOpsEnvWithGitHub extends DevSecOpsEnv {
  FETCH_IMPL?: typeof fetch;
  GITHUB_TOKEN?: string;
}

export interface GitHubJobRun {
  id: number;
  name: string;
  status: 'queued' | 'in_progress' | 'completed';
  conclusion: 'success' | 'failure' | 'skipped' | 'cancelled' | null;
  durationSec?: number | null;
  htmlUrl?: string;
}

export interface GitHubWorkflowRunSummary {
  runId: number;
  runNumber: number;
  workflowName: string;
  status: 'queued' | 'in_progress' | 'completed';
  conclusion: 'success' | 'failure' | 'skipped' | 'cancelled' | null;
  htmlUrl: string;
  updatedAt: string;
  jobs: GitHubJobRun[];
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Cache-Control': 'no-store'
    }
  });
}

async function fetchGitHubJson<T>(
  fetchImpl: typeof fetch,
  url: string,
  githubToken?: string
): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), GITHUB_TIMEOUT_MS);
  try {
    const headers: Record<string, string> = {
      Accept: 'application/vnd.github+json',
      'User-Agent': '0trust-lab-devsecops-gatekeeper'
    };
    if (githubToken) {
      headers.Authorization = `Bearer ${githubToken}`;
    }
    const res = await fetchImpl(url, { method: 'GET', headers, signal: controller.signal });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function onRequestGet(context: {
  request: Request;
  env: DevSecOpsEnvWithGitHub;
}): Promise<Response> {
  const fetchImpl = context.env.FETCH_IMPL ?? globalThis.fetch;
  const githubToken = context.env.GITHUB_TOKEN;

  const runsRes = await fetchGitHubJson<{
    workflow_runs?: Array<{
      id: number;
      run_number: number;
      name?: string;
      status: 'queued' | 'in_progress' | 'completed';
      conclusion: 'success' | 'failure' | 'skipped' | 'cancelled' | null;
      html_url: string;
      updated_at: string;
    }>;
  }>(
    fetchImpl,
    `https://api.github.com/repos/${LAB4_GITHUB_REPO}/actions/runs?per_page=8`,
    githubToken
  );

  const runs = runsRes?.workflow_runs;
  if (!runs || runs.length === 0) {
    return jsonResponse({
      source: 'fallback',
      repo: LAB4_GITHUB_REPO,
      githubRun: null,
      fetched_at: new Date().toISOString()
    });
  }

  const preferred =
    runs.find((r) => (r.name || '').includes('DAG')) ?? runs[0];
  const jobsRes = await fetchGitHubJson<{
    jobs?: Array<{
      id: number;
      name: string;
      status: 'queued' | 'in_progress' | 'completed';
      conclusion: 'success' | 'failure' | 'skipped' | 'cancelled' | null;
      started_at?: string | null;
      completed_at?: string | null;
      html_url?: string;
    }>;
  }>(
    fetchImpl,
    `https://api.github.com/repos/${LAB4_GITHUB_REPO}/actions/runs/${preferred.id}/jobs`,
    githubToken
  );

  const jobs: GitHubJobRun[] = (jobsRes?.jobs ?? []).map((j) => {
    let durationSec: number | null = null;
    if (j.started_at && j.completed_at) {
      const diffMs = Date.parse(j.completed_at) - Date.parse(j.started_at);
      if (Number.isFinite(diffMs) && diffMs >= 0) {
        durationSec = Math.max(1, Math.round(diffMs / 1000));
      }
    }
    return {
      id: j.id,
      name: j.name,
      status: j.status,
      conclusion: j.conclusion,
      durationSec,
      htmlUrl: j.html_url
    };
  });

  const summary: GitHubWorkflowRunSummary = {
    runId: preferred.id,
    runNumber: preferred.run_number,
    workflowName: preferred.name || 'DevSecOps Scanner & OPA DAG',
    status: preferred.status,
    conclusion: preferred.conclusion,
    htmlUrl: preferred.html_url,
    updatedAt: preferred.updated_at,
    jobs
  };

  return jsonResponse({
    source: 'github-live',
    repo: LAB4_GITHUB_REPO,
    githubRun: summary,
    fetched_at: new Date().toISOString()
  });
}
