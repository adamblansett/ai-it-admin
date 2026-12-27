# AI IT Administrator

> Open-source, self-hosted AI IT administration platform for user provisioning, infrastructure health monitoring, access control audits, and incident triage ticketing.

**Roadmap Stage:** Phase 2 — Production Hardening & Live Enterprise Integrations · **Status:** Implemented

## Core Capabilities

- **Identity & Live SCIM 2.0 Connectors (`/api/v1/identity`, `/api/v1/connectors/scim`):** Joiner/mover/leaver least-privilege role templates, SCIM 2.0 dry-run diff previews, RFC 7644 `BulkRequest` JSON payload export, live SSRF-hardened `OktaSCIMConnector` and `EntraIDSCIMConnector` paginated `/Users` and `/Groups` sync, and **HTTP 409 HITL approval gating** before any mutating SCIM deprovisioning (`PATCH active=false` / `DELETE`).
- **Health Monitoring & Incident Triage (`/api/v1/telemetry`):** Service telemetry ingestion, TLS certificate expiry and quota alerts, HMAC-SHA256 Alertmanager webhooks, fingerprint-based alert deduplication, severity classification, and cited runbook triage.
- **Access Control Audits & Scheduled Workers (`/api/v1/access-audit`, `/api/v1/workers`):** Automated SaaS entitlement scans plus Celery + Celery Beat scheduled audits for stale accounts, MFA compliance sweeps, orphaned license detection, and hourly SHA-256 audit-chain integrity verification (with offline eager/inline fallback).
- **Runbooks RAG & Advisory Remediation (`/api/v1/runbooks`):** Deterministic hybrid vector + keyword retrieval and citation-grounded incident remediation drafts permanently locked to `advisory_only` with zero blind shell execution.
- **Governance, Integrations & Observability (`/api/v1/governance`, `/api/v1/integrations`, `/api/v1/metrics`):** Unified HITL approval queue (`viewer`, `operator`, `it_approver`, `admin` RBAC), SSRF-guarded Slack/PagerDuty notification connectors, sliding-window rate limiting, Prometheus metrics, tamper-evident SHA-256 audit chain verification, and outbound cloud secret/PII scrubbing (`LLM_REDACT_PII_FOR_CLOUD=true`).

## Architecture & Engineering Standards

- **Backend (`backend/`):** Python 3.12+, FastAPI, Pydantic v2, async SQLAlchemy 2.0 + Alembic migrations, Celery + Celery Beat scheduled workers, live Okta & Microsoft Entra ID SCIM 2.0 `httpx` connectors, typed settings with production fail-fast validation, sliding-window `RateLimitMiddleware`, pure ASGI security-header middleware, structured `structlog` JSON logging, Prometheus `/api/v1/metrics`, and `/api/v1/health` (`/live`, `/ready`) probes.
- **Frontend (`frontend/`):** React 18, TypeScript, Vite, Tailwind CSS control plane across 6 modules (`Overview`, `Identity & SCIM`, `Health & Triage`, `Access Audits`, `Runbooks RAG`, `Approvals & Audit`) with Vitest + Testing Library unit tests and Playwright Chromium E2E tests served behind unprivileged Nginx in production.
- **Privacy & AI Routing (`backend/app/llm/`):** Offline deterministic `mock` mode for CI/dev, local-first open-weights Ollama adapter, and PII/secret-redacted cloud Gemini fallback.
- **Containers & CI (`.github/workflows/ci.yml`):** Multi-stage Dockerfiles, PostgreSQL (`pgvector`) + Redis + `celery-worker` + `celery-beat` Compose topology, Ruff + Mypy + Pytest checks, TypeScript + Vitest + Vite build + Playwright E2E, `npm audit`, and Trivy filesystem scanning.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full module and security architecture and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for production deployment, Cloud Run, Prometheus, and Alertmanager configuration.

## Quickstart

### Backend (Local Dev & Tests)

```bash
cd backend
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
alembic upgrade head
uvicorn app.main:app --reload --port 8000
```

Verify lint, types, and tests:

```bash
ruff check app tests alembic
mypy app
pytest -v
```

### Frontend (Local Dev & Tests)

```bash
cd frontend
npm ci
npm run dev
```

Verify typecheck, unit tests, production bundle, and Playwright E2E suite:

```bash
npx tsc --noEmit
npm run test
npm run build
npm run test:e2e
```

### Docker Compose

```bash
docker compose up --build
```

- Frontend UI: `http://localhost:3000`
- Backend API & OpenAPI Docs: `http://localhost:8000/docs`

---

## License

Licensed under the [MIT License](LICENSE).

---

## Production Deployment & Custom Engineering

Need this platform deployed privately in your VPC, integrated with internal systems, or reviewed for production readiness?

- **Architecture Case Study:** [https://adamblansett.com/portfolio/ai-it-admin/](https://adamblansett.com/portfolio/ai-it-admin/)
- **Related Solution / Service:** [Private Self-Hosted AI Solutions](https://adamblansett.com/solutions/)
- **Next Steps:** [Book a free 30-minute call](https://adamblansett.com/book/) or start with a fixed-scope [48-Hour Codebase Audit ($2,500)](https://adamblansett.com/services/#codebase-audit). Size your private GPU stack with the [LLM GPU & VRAM Calculator](https://adamblansett.com/tools/llm-gpu-calculator/).
