import { readFileSync } from 'node:fs';
import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { loadPolicy, type LoadedPolicy } from '@open-policy-agent/opa-wasm';

export interface OpaGatekeeperInput {
  pr_preset: string;
  policy_clauses: {
    require_pinned_sha: boolean;
    block_secrets: boolean;
    require_cosign_oidc: boolean;
    block_public_acl: boolean;
  };
  github_actions: Array<{
    uses: string;
    ref: string;
    file: string;
    line: number;
  }>;
  detected_secrets: Array<{
    rule_id: string;
    file: string;
    line: number;
  }>;
  iac_acls: Array<{
    resource: string;
    acl: string;
    file: string;
    line: number;
  }>;
  sbom_components: Array<{
    name: string;
    version: string;
    purl: string;
  }>;
  cosign: {
    crypto_verified: boolean;
    reason?: string;
  };
}

export interface OpaEvaluationResult {
  allow: boolean;
  violations: string[];
  unmet_clauses: string[];
  query: string;
  decision_id: string;
  evaluation_ms: number;
  engine: 'live-opa';
}

let cachedPolicyPromise: Promise<LoadedPolicy> | null = null;

function resolvePolicyWasmPath(): string {
  const cwdCandidate = resolve(process.cwd(), 'policies/gatekeeper.wasm');
  try {
    readFileSync(cwdCandidate);
    return cwdCandidate;
  } catch {
    const here = dirname(fileURLToPath(import.meta.url));
    return resolve(here, '../../../policies/gatekeeper.wasm');
  }
}

async function getLoadedPolicy(): Promise<LoadedPolicy> {
  if (!cachedPolicyPromise) {
    cachedPolicyPromise = (async () => {
      const wasmBuffer = readFileSync(resolvePolicyWasmPath());
      return loadPolicy(wasmBuffer);
    })();
  }
  return cachedPolicyPromise;
}

export async function evaluateOpaPolicy(input: OpaGatekeeperInput): Promise<OpaEvaluationResult> {
  const started = performance.now();
  const policy = await getLoadedPolicy();
  const results = policy.evaluate(input);
  const evaluationMs = Math.max(0.1, Number((performance.now() - started).toFixed(2)));

  const rawResult = (results?.[0]?.result ?? {}) as {
    allow?: boolean;
    violations?: unknown;
    unmet_clauses?: unknown;
    query?: string;
  };

  const toArray = (val: unknown): string[] => {
    if (Array.isArray(val)) return val.map(String).sort();
    return [];
  };

  const decisionId =
    typeof globalThis.crypto?.randomUUID === 'function'
      ? `opa-${globalThis.crypto.randomUUID().slice(0, 12)}`
      : `opa-${Date.now().toString(36)}`;

  return {
    allow: Boolean(rawResult.allow),
    violations: toArray(rawResult.violations),
    unmet_clauses: toArray(rawResult.unmet_clauses),
    query: rawResult.query ?? 'data.zerotrust.admission.result',
    decision_id: decisionId,
    evaluation_ms: evaluationMs,
    engine: 'live-opa'
  };
}
