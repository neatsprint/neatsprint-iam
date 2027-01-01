# neatsprint-iam

NeatSprint **IAM Service**.

| Item | Value |
| :--- | :--- |
| Service name | `iam` |
| Container port | `8000` |
| Host port (dev) | `8001` |
| Gateway prefix | `/api/v1/iam` |
| Database | `db_iam` |
| Owner | OpenCade (AI) / Laksiri (approval) |

## Responsibilities

See `../../docs/ARCHITECTURE.md` §3.3 for the authoritative boundary. This service owns its
logical database and must never read another service's tables.

## Run locally

```bash
uv sync
cp .env.example .env
uv run uvicorn neatsprint_iam.main:app --reload --port 8000
```

Or from the orchestrator: `docker compose up -d neatsprint-iam`.

## Email (SMTP)

Local development captures invitations and password-reset emails in Mailpit (`SMTP_HOST=mailpit`,
`SMTP_PORT=1025`, no authentication or TLS). External providers are configured through the
environment:

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `SMTP_HOST` | `mailpit` | SMTP hostname |
| `SMTP_PORT` | `1025` | SMTP port |
| `SMTP_FROM` | `NeatSprint <no-reply@neatsprint.local>` | From header; must be a verified sender/alias |
| `SMTP_USERNAME` | unset | SMTP username (set together with `SMTP_PASSWORD`) |
| `SMTP_PASSWORD` | unset | SMTP password or provider app password |
| `SMTP_START_TLS` | `false` | Upgrade the connection with STARTTLS (typically port 587) |
| `SMTP_USE_TLS` | `false` | Connect over implicit TLS (typically port 465) |
| `SMTP_TIMEOUT_SECONDS` | `10` | SMTP connection timeout |
| `EMAIL_ENABLED` | `true` | Set `false` to skip all outbound email |

`SMTP_START_TLS` and `SMTP_USE_TLS` are mutually exclusive. Example for a Zoho Mail free
organization on a custom domain (use an app password when Zoho two-factor authentication is on):

```dotenv
SMTP_HOST=smtp.zoho.com
SMTP_PORT=587
SMTP_FROM="NeatSprint <admin@neatsprint.com>"
SMTP_USERNAME=admin@neatsprint.com
SMTP_PASSWORD=<zoho-app-password>
SMTP_START_TLS=true
SMTP_USE_TLS=false
```

## Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| GET | `/healthz` | Liveness (no dependencies) |
| GET | `/readyz` | Readiness (database check) |
| GET | `/metrics` | Prometheus metrics |
| GET | `/api/v1/ping` | Skeleton echo |

Domain endpoints are added per `docs/DEVELOPMENT_PLAN.md`.

## Test

```bash
uv run pytest
uv run ruff check .
uv run mypy src
```

## Standards

- Tenant scoping: every tenant-owned query filters `tenant_id` (docs/SECURITY.md).
- Errors: raise `neatsprint_lib.errors.ApiError`; never hand-build error JSON.
- Logs: JSON via `neatsprint_lib.logging`; no PII, tokens or screenshot content.
- Contracts: regenerate `neatsprint-contracts/openapi/iam.yaml` with
  `uv run python scripts/export_openapi.py` whenever an endpoint changes; platform CI fails on drift.
