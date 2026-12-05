import React, { useEffect, useState } from 'react';
import { LayoutGrid, X } from 'lucide-react';

export interface LabBriefModalProps {
  open: boolean;
  onClose: () => void;
  userName?: string | null;
}

type BriefTab = 'scenarios' | 'objective' | 'architecture';

function useCampusUserName(open: boolean, propUserName?: string | null): string | null {
  const [fetchedName, setFetchedName] = useState<string | null>(null);

  useEffect(() => {
    if (!open || propUserName !== undefined) return;
    let cancelled = false;
    fetch('/api/campus/me', { credentials: 'include', cache: 'no-store' })
      .then(async (res) => {
        if (!res.ok) return null;
        return (await res.json()) as { authenticated?: boolean; name?: string | null };
      })
      .then((data) => {
        if (!cancelled && data?.authenticated && typeof data.name === 'string' && data.name.trim()) {
          setFetchedName(data.name.trim());
        }
      })
      .catch(() => {
        // Ignore when running locally or unauthenticated
      });
    return () => {
      cancelled = true;
    };
  }, [open, propUserName]);

  return propUserName !== undefined ? propUserName : fetchedName;
}

export function LabBriefModal({ open, onClose, userName }: LabBriefModalProps): React.ReactElement | null {
  const [activeTab, setActiveTab] = useState<BriefTab>('scenarios');
  const resolvedUserName = useCampusUserName(open, userName);
  const defenderName = resolvedUserName || 'You';

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label="Lab Brief"
      onClick={onClose}
      style={{
        position: 'fixed',
        inset: 0,
        zIndex: 60,
        backgroundColor: 'rgba(15, 23, 42, 0.55)',
        backdropFilter: 'blur(3px)',
        overflowY: 'auto',
        WebkitOverflowScrolling: 'touch',
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'center',
        padding: '20px 16px'
      }}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        style={{
          width: '100%',
          maxWidth: '940px',
          margin: 'auto',
          backgroundColor: 'var(--bg-surface)',
          border: '1px solid var(--border-subtle)',
          borderRadius: 'var(--radius-lg)',
          boxShadow: 'var(--shadow-lg)',
          overflow: 'hidden'
        }}
      >
        {/* Modal Header */}
        <div
          style={{
            padding: '14px 18px',
            borderBottom: '1px solid var(--border-subtle)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '12px',
            backgroundColor: 'var(--bg-canvas)'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <span
              style={{
                width: '28px',
                height: '28px',
                borderRadius: '6px',
                backgroundColor: 'var(--accent-primary-dim)',
                color: 'var(--accent-primary-ink)',
                display: 'inline-flex',
                alignItems: 'center',
                justifyContent: 'center'
              }}
            >
              <LayoutGrid size={15} />
            </span>
            <div>
              <h2 style={{ fontSize: '15px', fontWeight: 700, color: 'var(--text-primary)', margin: 0 }}>
                Lab Brief · DevSecOps &amp; Supply-Chain Gatekeeper
              </h2>
              <div style={{ fontSize: '12px', color: 'var(--text-muted)' }}>
                2-Seat Release Engineering &amp; AppSec Gatekeeper with Real OPA/Rego WASM + ECDSA P-256 Attestation.
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            className="btn btn-sm"
            aria-label="Close Lab Brief"
            style={{ padding: '4px 8px' }}
          >
            <X size={15} />
          </button>
        </div>

        {/* Tab Switcher */}
        <div
          style={{
            display: 'flex',
            gap: '4px',
            padding: '8px 18px',
            borderBottom: '1px solid var(--border-subtle)',
            backgroundColor: 'var(--bg-surface)',
            flexWrap: 'wrap'
          }}
        >
          <button
            type="button"
            onClick={() => setActiveTab('scenarios')}
            className="btn btn-sm"
            style={{
              backgroundColor: activeTab === 'scenarios' ? 'var(--accent-primary-dim)' : 'transparent',
              borderColor: activeTab === 'scenarios' ? 'var(--accent-primary-border)' : 'transparent',
              color: activeTab === 'scenarios' ? 'var(--accent-primary-ink)' : 'var(--text-secondary)',
              fontWeight: activeTab === 'scenarios' ? 700 : 500
            }}
          >
            1. Scenarios
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('objective')}
            className="btn btn-sm"
            style={{
              backgroundColor: activeTab === 'objective' ? 'var(--accent-primary-dim)' : 'transparent',
              borderColor: activeTab === 'objective' ? 'var(--accent-primary-border)' : 'transparent',
              color: activeTab === 'objective' ? 'var(--accent-primary-ink)' : 'var(--text-secondary)',
              fontWeight: activeTab === 'objective' ? 700 : 500
            }}
          >
            2. Objective
          </button>
          <button
            type="button"
            onClick={() => setActiveTab('architecture')}
            className="btn btn-sm"
            style={{
              backgroundColor: activeTab === 'architecture' ? 'var(--accent-primary-dim)' : 'transparent',
              borderColor: activeTab === 'architecture' ? 'var(--accent-primary-border)' : 'transparent',
              color: activeTab === 'architecture' ? 'var(--accent-primary-ink)' : 'var(--text-secondary)',
              fontWeight: activeTab === 'architecture' ? 700 : 500
            }}
          >
            3. Architecture
          </button>
        </div>

        {/* Tab Body */}
        <div style={{ padding: '18px', display: 'flex', flexDirection: 'column', gap: '16px' }}>
          {activeTab === 'scenarios' && (
            <>
              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
                  gap: '12px'
                }}
              >
                <div
                  style={{
                    padding: '14px',
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--border-subtle)',
                    backgroundColor: 'var(--bg-canvas)'
                  }}
                >
                  <div style={{ fontSize: '12px', fontWeight: 700, color: 'var(--accent-primary-ink)' }}>
                    SEAT 1 · RELEASE ENGINEER
                  </div>
                  <div style={{ fontSize: '15px', fontWeight: 700, marginTop: '4px' }}>
                    Jordan Lee
                  </div>
                  <p style={{ fontSize: '13px', color: 'var(--text-secondary)', margin: '6px 0 0' }}>
                    Inspects candidate Pull Requests (<code className="mono">PR #418</code>–<code className="mono">PR #422</code>), runs the 5-job scanner fan-in DAG, and submits PRs to the live OPA/Rego admission gate.
                  </p>
                </div>

                <div
                  style={{
                    padding: '14px',
                    borderRadius: 'var(--radius-md)',
                    border: '1px solid var(--border-subtle)',
                    backgroundColor: 'var(--bg-canvas)'
                  }}
                >
                  <div style={{ fontSize: '12px', fontWeight: 700, color: '#6d28d9' }}>
                    SEAT 2 · APPSEC GATEKEEPER
                  </div>
                  <div style={{ fontSize: '15px', fontWeight: 700, marginTop: '4px' }}>
                    {defenderName}
                  </div>
                  <p style={{ fontSize: '13px', color: 'var(--text-secondary)', margin: '6px 0 0' }}>
                    Enforces the 4 fail-closed OPA/Rego admission clauses (<code className="mono">require_pinned_sha</code>, <code className="mono">block_secrets</code>, <code className="mono">require_cosign_oidc</code>, <code className="mono">block_public_acl</code>) and verifies cryptographic SLSA provenance.
                  </p>
                </div>
              </div>

              <div
                style={{
                  padding: '14px',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--border-subtle)',
                  backgroundColor: 'var(--bg-surface)'
                }}
              >
                <div style={{ fontSize: '13px', fontWeight: 700, marginBottom: '8px' }}>
                  Supply-Chain Traps Covered by <code className="mono">policies/gatekeeper.rego</code>
                </div>
                <ul style={{ margin: 0, paddingLeft: '18px', fontSize: '13px', color: 'var(--text-secondary)', lineHeight: 1.7 }}>
                  <li><strong>PR #418 (Typosquatting):</strong> <code className="mono">reqeusts-oauth==1.3.1</code> caught by CycloneDX SBOM set membership (<code className="mono">SBOM-TYPOSQUAT-001</code>).</li>
                  <li><strong>PR #419 (Leaked Secret):</strong> Hardcoded AWS key <code className="mono">AKIA...</code> caught by Gitleaks rule (<code className="mono">aws-access-token</code>).</li>
                  <li><strong>PR #420 (Unpinned Action):</strong> Mutable <code className="mono">actions/checkout@main</code> rejected by Rego 40-char hex SHA regex (<code className="mono">OPA-PINNED-SHA-001</code>).</li>
                  <li><strong>PR #421 (Public IaC ACL):</strong> <code className="mono">acl = "public-read"</code> blocked by Checkov rule (<code className="mono">CKV_AWS_20</code>).</li>
                  <li><strong>PR #422 (Clean Attested PR):</strong> Passes all scanners, 4/4 OPA clauses, and real WebCrypto ECDSA P-256 SLSA provenance verification (<code className="mono">HTTP 200 ALLOW</code>).</li>
                </ul>
              </div>
            </>
          )}

          {activeTab === 'objective' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
              <div
                style={{
                  padding: '14px',
                  borderRadius: 'var(--radius-md)',
                  border: '1px solid var(--accent-primary-border)',
                  backgroundColor: 'var(--accent-primary-dim)'
                }}
              >
                <div style={{ fontSize: '13.5px', fontWeight: 700, color: 'var(--accent-primary-ink)' }}>
                  Zero Trust Supply-Chain Gate Objective
                </div>
                <p style={{ fontSize: '13px', color: 'var(--text-primary)', margin: '6px 0 0', lineHeight: 1.6 }}>
                  Never trust a CI pipeline or artifact by convention. Every Pull Request must pass deterministic <strong>OPA/Rego WASM</strong> policy evaluation (<code className="mono">data.zerotrust.admission.result</code>) and real <strong>WebCrypto ECDSA P-256</strong> signature verification over its canonical SLSA v1.0 / in-toto provenance statement before admission.
                </p>
              </div>

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                  gap: '12px'
                }}
              >
                <div style={{ padding: '12px', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)' }}>
                  <div style={{ fontSize: '12.5px', fontWeight: 700 }}>1. Real OPA WASM Engine</div>
                  <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: '4px 0 0' }}>
                    Evaluates compiled <code className="mono">policies/gatekeeper.wasm</code> in-process via <code className="mono">@open-policy-agent/opa-wasm</code>, returning genuine <code className="mono">decision_id</code>, <code className="mono">evaluation_ms</code>, and <code className="mono">violations</code>.
                  </p>
                </div>
                <div style={{ padding: '12px', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)' }}>
                  <div style={{ fontSize: '12.5px', fontWeight: 700 }}>2. Real ECDSA P-256 Verification</div>
                  <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: '4px 0 0' }}>
                    Verifies Sigstore/SLSA provenance bytes with <code className="mono">crypto.subtle.verify</code> (ECDSA P-256 / SHA-256). Tampering any claim flips the gate to <code className="mono">403 DENY</code>.
                  </p>
                </div>
                <div style={{ padding: '12px', border: '1px solid var(--border-subtle)', borderRadius: 'var(--radius-md)' }}>
                  <div style={{ fontSize: '12.5px', fontWeight: 700 }}>3. Per-Session KV Isolation</div>
                  <p style={{ fontSize: '12.5px', color: 'var(--text-secondary)', margin: '4px 0 0' }}>
                    All gate evaluations and policy states are scoped to <code className="mono">lab4:devsecops:&lt;sessionId&gt;</code> with 1h TTL and purged cleanly on lease end.
                  </p>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'architecture' && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              <div style={{ fontSize: '12.5px', color: 'var(--text-secondary)' }}>
                Public-safe runtime architecture showing browser SPA, Cloudflare edge router, GCP Cloud Run OPA WASM + WebCrypto engine, and Firestore session state:
              </div>
              <div
                style={{
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 'var(--radius-md)',
                  backgroundColor: '#f8fafc',
                  padding: '12px',
                  overflowX: 'auto'
                }}
              >
                <svg
                  viewBox="0 0 860 250"
                  width="100%"
                  role="img"
                  aria-label="Lab 4 DevSecOps Gatekeeper Architecture"
                  style={{ minWidth: '640px', display: 'block' }}
                >
                  <defs>
                    <marker id="arrow4" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#475569" />
                    </marker>
                  </defs>

                  {/* Browser */}
                  <rect x="16" y="65" width="165" height="110" rx="10" fill="#ffffff" stroke="#cbd5e1" strokeWidth="1.5" />
                  <text x="98" y="92" textAnchor="middle" fontSize="12" fontWeight="700" fill="#0f172a">Browser SPA</text>
                  <text x="98" y="112" textAnchor="middle" fontSize="10.5" fill="#475569">Seat 1: Release Eng</text>
                  <text x="98" y="128" textAnchor="middle" fontSize="10.5" fill="#475569">Seat 2: AppSec Gate</text>
                  <text x="98" y="148" textAnchor="middle" fontSize="10" fill="#2563eb">WebCrypto Fallback</text>

                  {/* Edge Router */}
                  <rect x="225" y="65" width="175" height="110" rx="10" fill="#eff6ff" stroke="#93c5fd" strokeWidth="1.5" />
                  <text x="312" y="92" textAnchor="middle" fontSize="12" fontWeight="700" fill="#1e40af">0trust-lab-router</text>
                  <text x="312" y="112" textAnchor="middle" fontSize="10.5" fill="#1e3a8a">Cloudflare Worker</text>
                  <text x="312" y="130" textAnchor="middle" fontSize="10" fill="#475569">Turnstile Lease Gate</text>
                  <text x="312" y="148" textAnchor="middle" fontSize="10" fill="#475569">X-Lab-Router-Secret</text>

                  {/* Cloud Run */}
                  <rect x="445" y="30" width="215" height="180" rx="10" fill="#ecfdf5" stroke="#6ee7b7" strokeWidth="1.5" />
                  <text x="552" y="56" textAnchor="middle" fontSize="12" fontWeight="700" fill="#065f46">GCP Cloud Run API</text>
                  <text x="552" y="75" textAnchor="middle" fontSize="10.5" fill="#047857">Node 22 + Hono</text>
                  <rect x="462" y="90" width="181" height="44" rx="6" fill="#ffffff" stroke="#a7f3d0" />
                  <text x="552" y="108" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#0f172a">OPA WASM Engine</text>
                  <text x="552" y="124" textAnchor="middle" fontSize="9.5" fill="#475569">policies/gatekeeper.wasm</text>
                  <rect x="462" y="144" width="181" height="48" rx="6" fill="#ffffff" stroke="#a7f3d0" />
                  <text x="552" y="162" textAnchor="middle" fontSize="10.5" fontWeight="700" fill="#0f172a">WebCrypto ECDSA P-256</text>
                  <text x="552" y="178" textAnchor="middle" fontSize="9.5" fill="#475569">SLSA v1.0 / Cosign Verify</text>

                  {/* Firestore */}
                  <rect x="700" y="65" width="144" height="110" rx="10" fill="#fef3c7" stroke="#fcd34d" strokeWidth="1.5" />
                  <text x="772" y="94" textAnchor="middle" fontSize="12" fontWeight="700" fill="#92400e">Firestore Native</text>
                  <text x="772" y="114" textAnchor="middle" fontSize="10.5" fill="#78350f">kv_state (TTL 1h)</text>
                  <text x="772" y="134" textAnchor="middle" fontSize="9.5" fill="#92400e">lab4:devsecops:</text>
                  <text x="772" y="148" textAnchor="middle" fontSize="9.5" fill="#92400e">&lt;sessionId&gt;</text>

                  {/* Arrows */}
                  <line x1="181" y1="120" x2="222" y2="120" stroke="#475569" strokeWidth="1.5" markerEnd="url(#arrow4)" />
                  <line x1="400" y1="120" x2="442" y2="120" stroke="#475569" strokeWidth="1.5" markerEnd="url(#arrow4)" />
                  <line x1="660" y1="120" x2="697" y2="120" stroke="#475569" strokeWidth="1.5" markerEnd="url(#arrow4)" />
                </svg>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
