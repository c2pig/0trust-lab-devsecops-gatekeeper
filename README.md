# 0trust-lab-devsecops-gatekeeper

**Lab 4 — DevSecOps & Supply-Chain Gatekeeper** for [`c2pig/0trust.dev`](https://0trust.dev) (`/devsecops-gatekeeper`, Archetype C).

Supply-chain PR triage (Syft SBOM, Gitleaks, Checkov), live OPA/Rego WASM admission evaluation (`policies/gatekeeper.wasm`), and keyless Cosign OIDC verification.

- **Live Endpoint**: `https://lab.0trust.dev/devsecops-gatekeeper`
- **Local Dev URL**: `http://localhost:5179/devsecops-gatekeeper/`
- **API Prefix**: `/api/devsecops-gatekeeper`
- **Architecture & Diagrams**: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)

## Role-Play Seats

- **Jordan Lee** (`Release Engineer · GitHub PR Author`) — *Pull Request & CI Runner*
- **Sora Takahashi** (`AppSec Gatekeeper · Policy-as-Code`) — *Syft/Cosign & OPA/Rego Workbench*

## Quick Start (Local Development)

The sandbox runs out of the box with in-memory state (`KV_BACKEND=memory`) and no external cloud secrets required:

```bash
npm ci
cp .env.example .env
npm run dev
```

This starts both the Vite frontend (`http://localhost:5179/devsecops-gatekeeper/`) and the local Hono API server (`http://127.0.0.1:8080`, proxied via `/api`).
- **Recompile OPA/Rego Policy WASM (optional, requires `opa` CLI)**: `npm run build:policy`


## Verification & Build

```bash
npm run typecheck
npm test
npm run build
npm run preview   # Preview built SPA on http://localhost:4179/devsecops-gatekeeper/
```

## API Surface

- `/api/devsecops-gatekeeper/evaluate-pr`

## Environment Variables

See [`.env.example`](.env.example) for all supported runtime, Firestore/KV, OTLP telemetry, and optional integration variables. Never commit `.env` or real credentials.
