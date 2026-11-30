import React from 'react';
import {
  CheckCircle2,
  Clock,
  ExternalLink,
  Loader2,
  RefreshCw,
  Workflow,
  XCircle
} from 'lucide-react';
import type { EvaluatePrResponse } from '../contracts/devsecopsContract';

export interface ScannerDagProps {
  evaluation?: EvaluatePrResponse | null;
  evaluating?: boolean;
  githubRun?: {
    runId: number;
    runNumber: number;
    workflowName: string;
    status: string;
    conclusion: string | null;
    htmlUrl: string;
    jobs: Array<{
      id: number;
      name: string;
      status: string;
      conclusion: string | null;
      durationSec?: number | null;
      htmlUrl?: string;
    }>;
  } | null;
  refreshingRun?: boolean;
  onRefreshRun?: () => void;
}

type DagNodeId = 'SYFT_SBOM' | 'GITLEAKS' | 'GH_ACTIONS_LINT' | 'CHECKOV_IAC' | 'OPA_GATEKEEPER';

const NODES: Array<{ id: DagNodeId; label: string; x: number; y: number; matcher: string }> = [
  { id: 'SYFT_SBOM', label: 'Syft SBOM', x: 20, y: 12, matcher: 'syft' },
  { id: 'GITLEAKS', label: 'Gitleaks', x: 20, y: 74, matcher: 'gitleaks' },
  { id: 'GH_ACTIONS_LINT', label: 'Actions SHA Lint', x: 20, y: 136, matcher: 'actions' },
  { id: 'CHECKOV_IAC', label: 'Checkov IaC', x: 20, y: 198, matcher: 'checkov' },
  { id: 'OPA_GATEKEEPER', label: 'OPA / Rego + Cosign', x: 320, y: 105, matcher: 'opa' }
];

const NODE_W = 190;
const NODE_H = 48;

export function ScannerDag({
  evaluation,
  evaluating = false,
  githubRun,
  refreshingRun = false,
  onRefreshRun
}: ScannerDagProps): React.ReactElement {
  const getNodeStatus = (id: DagNodeId): 'PASS' | 'BLOCK' | 'RUNNING' | 'WAITING' => {
    if (evaluating) return 'RUNNING';
    if (!evaluation) return 'WAITING';
    if (id === 'OPA_GATEKEEPER') {
      return evaluation.decision === 'ALLOW' ? 'PASS' : 'BLOCK';
    }
    const hasFinding = evaluation.findings.some((f) => f.scanner === id);
    return hasFinding ? 'BLOCK' : 'PASS';
  };

  return (
    <div
      style={{
        border: '1px solid var(--border-subtle)',
        borderRadius: 'var(--radius-sm)',
        backgroundColor: 'var(--bg-canvas)',
        overflow: 'hidden'
      }}
    >
      <div
        style={{
          padding: '8px 12px',
          borderBottom: '1px solid var(--border-subtle)',
          backgroundColor: 'var(--bg-surface)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: '8px',
          flexWrap: 'wrap'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '12px', fontWeight: 700 }}>
            <Workflow size={14} style={{ color: 'var(--accent-primary-ink)' }} />
            <span>CircleCI-Style Scanner Fan-In DAG</span>
          </span>
          {githubRun && (
            <span
              className={`badge mono ${
                githubRun.conclusion === 'success'
                  ? 'badge-emerald'
                  : githubRun.conclusion === 'failure'
                    ? 'badge-crimson'
                    : ''
              }`}
              style={{ fontSize: '10.5px' }}
            >
              GHA #{githubRun.runNumber} · {githubRun.conclusion ?? githubRun.status}
            </span>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          {githubRun?.htmlUrl && (
            <a
              href={githubRun.htmlUrl}
              target="_blank"
              rel="noreferrer"
              className="mono"
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: '4px',
                fontSize: '11px',
                color: 'var(--accent-primary-ink)',
                textDecoration: 'underline'
              }}
            >
              <span>View Actions Run</span>
              <ExternalLink size={11} />
            </a>
          )}
          {onRefreshRun && (
            <button
              type="button"
              className="btn btn-sm"
              disabled={refreshingRun}
              onClick={onRefreshRun}
            >
              <RefreshCw size={12} className={refreshingRun ? 'animate-spin' : undefined} />
              <span>{refreshingRun ? 'Syncing…' : 'Sync GHA'}</span>
            </button>
          )}
        </div>
      </div>

      <div style={{ overflowX: 'auto', padding: '10px 8px' }}>
        <div style={{ position: 'relative', width: '536px', height: '258px', margin: '0 auto' }}>
          <svg
            width={536}
            height={258}
            viewBox="0 0 536 258"
            style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }}
            aria-hidden="true"
          >
            {NODES.slice(0, 4).map((src) => {
              const target = NODES[4];
              const st = getNodeStatus(src.id);
              const stroke =
                st === 'BLOCK'
                  ? '#ef4444'
                  : st === 'PASS'
                    ? '#10b981'
                    : st === 'RUNNING'
                      ? '#3b82f6'
                      : '#cbd5e1';
              const startX = src.x + NODE_W;
              const startY = src.y + NODE_H / 2;
              const endX = target.x;
              const endY = target.y + NODE_H / 2;
              const midX = (startX + endX) / 2;
              return (
                <path
                  key={src.id}
                  d={`M ${startX} ${startY} C ${midX} ${startY}, ${midX} ${endY}, ${endX} ${endY}`}
                  fill="none"
                  stroke={stroke}
                  strokeWidth={2}
                  strokeDasharray={st === 'WAITING' || st === 'BLOCK' ? '4 4' : undefined}
                />
              );
            })}
          </svg>

          {NODES.map((node) => {
            const st = getNodeStatus(node.id);
            const ghJob = githubRun?.jobs.find((j) =>
              j.name.toLowerCase().includes(node.matcher)
            );
            const border =
              st === 'PASS'
                ? '#10b981'
                : st === 'BLOCK'
                  ? '#ef4444'
                  : st === 'RUNNING'
                    ? '#3b82f6'
                    : 'var(--border-subtle)';
            const icon =
              st === 'PASS' ? (
                <CheckCircle2 size={14} color="#10b981" />
              ) : st === 'BLOCK' ? (
                <XCircle size={14} color="#ef4444" />
              ) : st === 'RUNNING' ? (
                <Loader2 size={14} color="#3b82f6" className="animate-spin" />
              ) : (
                <Clock size={14} color="#94a3b8" />
              );

            return (
              <div
                key={node.id}
                style={{
                  position: 'absolute',
                  left: `${node.x}px`,
                  top: `${node.y}px`,
                  width: `${NODE_W}px`,
                  height: `${NODE_H}px`,
                  padding: '6px 10px',
                  borderRadius: '8px',
                  border: `1.5px solid ${border}`,
                  backgroundColor: 'var(--bg-surface)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: '6px'
                }}
              >
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', minWidth: 0 }}>
                  {icon}
                  <span
                    style={{
                      fontSize: '11.5px',
                      fontWeight: 700,
                      color: 'var(--text-primary)',
                      whiteSpace: 'nowrap',
                      overflow: 'hidden',
                      textOverflow: 'ellipsis'
                    }}
                  >
                    {node.label}
                  </span>
                </span>
                <span className="mono" style={{ fontSize: '10px', color: 'var(--text-muted)' }}>
                  {ghJob?.durationSec ? `${ghJob.durationSec}s` : st}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
