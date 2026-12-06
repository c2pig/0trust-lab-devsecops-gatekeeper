# Architecture — `0trust-lab-devsecops-gatekeeper` (Lab 4)

## Overview
`0trust-lab-devsecops-gatekeeper` is a standalone Model 1 Zero Trust interactive lab routed via `0trust-lab-router` at `https://lab.0trust.dev/devsecops-gatekeeper` (local dev: `http://localhost:5179` with Vite `/api` proxy → local Hono server on `:8080`). Static SPA assets (`dist/`) are hosted on Cloudflare Pages (`0trust-lab-devsecops-gatekeeper.pages.dev`), while `/api/devsecops-gatekeeper/*` requests are routed to a GCP Cloud Run backend backed by GCP Firestore Native (`kv_state`).

![DevSecOps Gatekeeper Architecture](diagrams/devsecops_gatekeeper_architecture.svg)

## Request Split & Runtime Topology

```mermaid
flowchart LR
  Visitor["Browser (https://lab.0trust.dev/devsecops-gatekeeper)"] --> Router["0trust-lab-router (Cloudflare Worker)"]
  Router -- "Static SPA (/devsecops-gatekeeper/*)" --> Pages["Cloudflare Pages (dist/ only)"]
  Router -- "/api/devsecops-gatekeeper/* + X-Lab-Router-Secret + X-Forwarded-Host" --> CloudRun["GCP Cloud Run (Hono + Node 22, min=0)"]
  CloudRun --> Firestore["GCP Firestore Native (kv_state + expireAt TTL)"]
```

## Key Boundaries & Components
1. **AppShell Header, `LabBriefModal`, `driver.js` Orientation & Dropdown Role Switcher (`developer` ↔ `appsec-gate`)**:
   - Compact responsive AppShell header with `All Labs`, lab title, live status pill, dropdown `RoleSwitcherBar` (with notification dots for pending policy rules or PR check results), `Lab Brief` (3-tab modal: `1. Scenarios`, `2. Objective`, `3. Architecture` in `src/components/devsecops-gatekeeper/LabBriefModal.tsx`), `Lab Tour` (`driver.js` orientation overlay), and `Reset`.
   - **Release Engineer (`Jordan Lee`)**: Git Pull Request & CI Checks view (`PR #418`–`PR #422`), CircleCI-style 5-job parallel-scanner fan-in DAG (`src/components/ScannerDag.tsx` syncing live GitHub Actions runs/jobs via `/api/devsecops-gatekeeper/pipeline-runs`), live changed-file diff preview, optional `Simulate Tampered SLSA Provenance` toggle on `CLEAN_PR`, and `Run CI Checks` execution against the fail-closed OPA WASM admission gate.
   - **AppSec Gatekeeper (`Sora Takahashi`)**: Policy Gate & Release Approval console with an interactive OPA/Rego admission clause table (`require_pinned_sha`, `block_secrets`, `require_cosign_oidc`, `block_public_acl`), Release Approval queue table, live `policies/gatekeeper.rego` preview, and exportable JSON attestation bundle.
2. **Strict Role Isolation & X-Ray Telemetry Drawer**:
   - Users switch personas exclusively through the AppShell dropdown without cross-role auto-switch shortcuts or tutorial trap banners; the sticky-bottom `XRayTelemetryDrawer` exposes live HTTP spans (distinguishing `live-opa` vs `browser-fallback`), OPA/Rego WASM traces (`decision_id`, `evaluation_ms`, `violations`, `query`), WebCrypto ECDSA P-256 verification status, CycloneDX SBOM PURLs, and scanner findings.
3. **Cloud Run Backend Adapter (`server/`), Real OPA WASM & WebCrypto (`server/routes/`)**:
   - **Shared Runtime & HTTP Server (`server/app.ts` → `@c2pig/lab-runtime`, `server/index.ts`)**: `server/app.ts` delegates to `createBaseLabApp` from `@c2pig/lab-runtime` (re-exporting `verifyRouterSecret`) inside the multi-stage `node:22-alpine` `Dockerfile` (`--mount=type=secret,id=npmrc,target=/root/.npmrc`, `COPY src ./src` and `COPY policies ./policies` in Stage 1 builder; Stage 2 runner copies `/app/dist-server` and `/app/policies`, non-root `USER node`, port `8080`) wrapping `POST /api/devsecops-gatekeeper/evaluate-pr` and `GET /api/devsecops-gatekeeper/pipeline-runs` (live GitHub Actions DAG run/job fetcher for `.github/workflows/devsecops-scanner-dag.yml`).
   - **`GET /healthz`**: Returns `200 { ok: true, lab: "devsecops-gatekeeper" }` (exempt from `X-Lab-Router-Secret` for Cloud Run startup/liveness probes; touches no secrets or Firestore).
   - **Fail-Closed Origin Auth**: Constant-time `crypto.timingSafeEqual` verification of `X-Lab-Router-Secret` on all `/api/*` routes; returns `403 FORBIDDEN_DIRECT_ORIGIN` if missing/invalid or if `LAB_ROUTER_SECRET` is unset in `ENVIRONMENT=production`.
   - **Firestore KV Adapter (`@c2pig/lab-runtime` `FirestoreKvAdapter`)**: Implements `STATE_KV` (`get`, `put` with `expirationTtl: 3600`, `delete`) over GCP Firestore Native collection `kv_state` with document IDs `devsecops-gatekeeper:${encodeURIComponent(key)}` (key prefix `lab4:devsecops:<sessionId>`) and **synchronous TTL enforcement on read** (`expireAt <= Date.now()` returns `null`). Automatically falls back to `MemoryKvAdapter` during local `npm run dev` when no GCP credentials are present.
   - **Observability & Redaction (`@c2pig/lab-runtime`, `@c2pig/lab-shell` `XRayTelemetryDrawer`)**: Propagates W3C `traceparent`, injects `_telemetry` and `X-Edge-Latency-Ms`, redacts JWT signatures in `Authorization`, never leaks `X-Lab-Router-Secret` or `OTLP_AUTH_HEADER`, and exports non-blocking OTLP `/v1/traces` + `/v1/logs` with `OTEL_SERVICE_NAME=zerotrust-lab-devsecops-gatekeeper` authenticated via GCP Secret Manager `grafana-otlp-auth-header` (`OTLP_AUTH_HEADER`). The X-Ray drawer surfaces a `Global Live Dashboard ↗` link to `https://0trust.dev/observability`.
   - **Real OPA/Rego WASM + WebCrypto ECDSA P-256 Policy Gate (`policies/gatekeeper.rego`, `policies/gatekeeper.wasm`, `server/routes/opaEvaluator.ts`, `src/engine/attestationCrypto.ts`)**: Enforces `MAX_BODY_BYTES = 65536`, strict `Set`-based `pr_preset` validation, `sanitizeSessionId()`, and `Cache-Control: no-store`. Verifies canonical SLSA v1.0 / in-toto provenance using WebCrypto `crypto.subtle.verify` (ECDSA P-256 / SHA-256), then evaluates `policies/gatekeeper.wasm` via `@open-policy-agent/opa-wasm` (`data.zerotrust.admission.result`). Returns `HTTP 403 DENY` whenever any `.rego` violation or unmet clause exists (including tampered signatures); returns `HTTP 200 ALLOW` with verified Cosign OIDC bundle only when all rules and cryptographic checks pass.
   - **`$0/mo` Client Fallback**: When the API is unreachable, `src/engine/devsecopsEngine.ts` runs deterministic client-side evaluation (still executing real browser `crypto.subtle.verify` ECDSA P-256 verification) and marks `opa_trace.engine = 'browser-fallback'`. `resetDevSecOpsEngineStore()` is wired to `LabLeaseGuard`'s `onLeaseEnded` callback to purge client state on lease release/expiry.
4. **Infrastructure, OPA Prebuild Hook & Reusable CI/CD (`infra/terraform/`, `.github/workflows/`)**:
   - **Cloudflare Pages (Static SPA)**: `managed-infrastructure//modules/cloudflare-pages-lab?ref=v1.0.0` (`enable_custom_domain = false`). `deploy.yml` delegates to `c2pig/0trust.dev/.github/workflows/reusable-lab-deploy.yml@main` with `prebuild_command` compiling `policies/gatekeeper.wasm` via `opa build`.
   - **GCP Cloud Run API**: `managed-infrastructure//modules/cloud-run-lab?ref=v1.0.0` (`min_instance_count = 0`, `$0` idle cost). `reusable-lab-deploy.yml` runs `prebuild_command` before Docker BuildKit (`--secret id=npmrc`), pushes to Artifact Registry (`zerotrust-labs/devsecops-gatekeeper:${GITHUB_SHA}`), and deploys to Cloud Run.
   - **Terraform Remote GCS State (`infra/terraform/backend.tf`) & Reusable CI**: Declares remote `backend "gcs"` (`bucket = "0trust-dev-tfstate"`, `prefix = "labs/devsecops-gatekeeper"`). `.github/workflows/{ci,diagram-check}.yml` delegate to `reusable-lab-{ci,diagram-check}.yml@main` while preserving `.github/workflows/devsecops-scanner-dag.yml`.

---

## Turnstile & 5-Minute Single-Session Lease Gate
- **Frontend Guard (`@c2pig/lab-shell` `LabLeaseGuard`)**: `src/App.tsx` wraps `<DevSecOpsGatekeeperPage>` with `<LabLeaseGuard labSlug="devsecops-gatekeeper" labTitle="DevSecOps & Supply-Chain Gatekeeper">`.
- **Edge Enforcement (`0trust-lab-router` + `LabLeaseDO`)**: Queries `GET /api/lease/devsecops-gatekeeper/status`, renders the explicit Cloudflare Turnstile widget (`0x4AAAAAAGVF1oWC5CsFWn-J`) when available, acquires an `HttpOnly; Secure; SameSite=Lax` lease cookie (`lab_lease_devsecops-gatekeeper`) via `POST /api/lease/devsecops-gatekeeper/acquire` (300s hard cap, 25 calls/lease, 200 calls/UTC day), shows a countdown lock screen when occupied, and exposes a floating `MM:SS + End Lab` pill while active.
- **Zero Engine Changes**: All existing same-origin `/api/devsecops-gatekeeper/*` requests carry the `HttpOnly` lease cookie automatically; local development (`localhost` / `127.0.0.1`) and disabled lease configs pass through transparently.
- **Bounded Fallback & 3-Layer Unit Testing (`tests/`)**:
  - Unit-test / unbound-KV fallback map in `server/routes/evaluate-pr.ts` is bounded (`MAX_EPHEMERAL_ENTRIES = 256`) with `1h` TTL eviction and is never written when `STATE_KV` is bound.
  - **Layer 1 (`tests/server.test.ts`)**: Cloud Run adapter security & API invariants (`X-Lab-Router-Secret`, `/healthz`, TTL expiry, `X-Forwarded-Host`, JWT/secret redaction, `413 PAYLOAD_TOO_LARGE`, `400 INVALID_JSON` / `INVALID_PR_PRESET`).
  - **Layer 2 (`tests/api.test.ts`)**: Route handler (`server/routes/evaluate-pr.ts`) tested with `MemoryKvAdapter` for 4-clause OPA/Rego truth table, edge fallback parity with `evaluatePrLocally`, fail-closed `413`/`400` validation, and per-session KV isolation.
  - **Layer 3 (`tests/engine.test.ts`, `tests/selectors.test.ts`)**: Pure engine (`src/engine/devsecopsEngine.ts`) and DOM-free UI selectors (`src/engine/devsecopsSelectors.ts`) tested with `tsx --test` (`node:test`).
