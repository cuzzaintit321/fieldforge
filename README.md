# ⚡ FieldForge

[![Regression tests](https://github.com/cuzzaintit321/fieldforge/actions/workflows/tests.yml/badge.svg)](https://github.com/cuzzaintit321/fieldforge/actions/workflows/tests.yml)

![FieldForge — Field service management platform](assets/fieldforge-cover.png)

**Field-service command center for home-service businesses.** A self-hosted, multi-tenant SaaS MVP built with FastAPI, SQLite (WAL mode), and a zero-build vanilla JS frontend.

---

## Engineering overview

A field-service SaaS MVP built around company-scoped operational records. Its API, browser interface and SQLite persistence support the lifecycle from customer intake to dispatch and invoicing, while tenant separation and authenticated roles are essential design boundaries.

**Source map**

- [`app`](app) — Application and dashboard.
- [`compose.yaml`](compose.yaml) — Deployment configuration.
- [`snapshot.py`](snapshot.py) — Database backup and restore.
- [`docs`](docs) — Architecture and policy.
- [`tests`](tests) — Regression coverage.

## Included

- Company registration and 7-day HMAC-signed login sessions (`HttpOnly` + `SameSite=Lax` cookies with double-submit CSRF protection for the browser UI, plus `Authorization: Bearer` support for API clients)
- Per-session revocation on logout (`revoked_sessions`) and cross-worker SQLite rate limiting on login/registration
- Strict multi-tenant isolation by `company_id` across owner, dispatcher, and technician roles
- Customer directory with escaped search and editing (restricted to owners and dispatchers)
- Job scheduling, crew assignment, month-view dispatch calendar, status updates, per-job author notes, and responsive technician view
- Service catalog with standard pricing and estimated durations
- Estimates and invoices with manual status tracking and safe DOM-based printable documents
- Revenue and scheduling summary cards
- Mobile-responsive interface, FastAPI JSON API, hardened non-root Docker image, Docker Compose configuration, and verified SQLite online backup/restore CLI

## Not included yet

No automatic payments, Stripe integration, AI phone receptionist, SMS, emails, GPS tracking, recurring billing, tax calculation, webhook processing, password reset, invitations, MFA, or external database clustering. Invoice paid status is a **manual bookkeeping status**, not payment verification. This is an MVP, not payment or accounting software.

---

## Quick Start (Docker Compose)

```bash
git clone https://github.com/cuzzaintit321/fieldforge.git
cd fieldforge
cp .env.example .env
# Generate a stable signing secret (at least 32 characters), replacing the placeholder in .env:
python3 - <<'PY'
from pathlib import Path
import secrets
p = Path('.env')
p.write_text(p.read_text().replace('REPLACE_WITH_A_RANDOM_SECRET', secrets.token_urlsafe(48)))
PY
docker compose up -d --build
docker compose ps
```

The default Compose port is **`127.0.0.1:8125`**, intentionally bound to loopback only. Open from another machine through an SSH tunnel:

```bash
ssh -L 8125:127.0.0.1:8125 your-server
```

Then visit `http://127.0.0.1:8125` on the machine running the SSH tunnel. For a public HTTPS deployment, terminate TLS with a reverse proxy (such as Caddy) forwarding to `127.0.0.1:8125` with `X-Forwarded-Proto: https`, and set `ALLOW_REGISTRATION=false` once initial workspaces are created. **Do not expose port 8125 directly to the public internet.**

### Local Non-Docker Development

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export APP_ENV=development
export DATABASE_PATH="$PWD/dev.db"
export APP_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
uvicorn app.main:app --reload
```

---

## Configuration & Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `APP_SECRET` | *(required in prod)* | HMAC signing secret for session tokens and rate-limit digests. Must be `>= 32` characters in production and not a placeholder value. |
| `APP_ENV` | `production` *(Docker)* | Runtime environment (`production`, `development`, or `test`). Production mode fails closed if `APP_SECRET` is missing or weak. |
| `DATABASE_PATH` | `/data/fieldforge.db` | Filesystem path to the SQLite database file (SQLite 3.35+ required). |
| `COOKIE_SECURE` | `auto` | Controls the `Secure` attribute on `ff_session` and `ff_csrf` cookies (`auto`, `true`, `false`). `auto` enables `Secure` on HTTPS or `X-Forwarded-Proto: https`. |
| `ALLOW_REGISTRATION` | `true` | Set to `false` to disable self-service company sign-up (`POST /api/register` returns `403`). |
| `CORS_ORIGINS` | *(empty)* | Comma-separated list of allowed cross-origin URLs. Empty disables CORS (same-origin only). Wildcard `*` is rejected. |
| `FIELD_FORGE_PORT` | `8125` | Loopback host port mapped to container port `8000` in `compose.yaml`. |

See [`.env.example`](.env.example) for a starter template.

---

## Architecture Overview

FieldForge uses a single-process or multi-worker FastAPI backend backed by SQLite in WAL mode with foreign keys enabled:

- **Backend**: [`app/main.py`](app/main.py) handles authentication, RBAC, tenant-scoped SQL queries, CSRF verification, CSP/security headers, and lifecycle management (startup schema initialization + graceful WAL checkpoint on shutdown).
- **Frontend**: [`app/static/index.html`](app/static/index.html), [`app/static/app.js`](app/static/app.js), and [`app/static/style.css`](app/static/style.css) render all views using safe DOM APIs (`document.createElement` / `textContent`, zero `innerHTML` or `document.write`) under a strict Content Security Policy.
- **Backup & Recovery**: [`snapshot.py`](snapshot.py) uses SQLite's online backup API to write SHA-256-verified ZIP archives and restores into fresh `0700` directories with path-containment and integrity checks.

For system diagrams, database schema, and security controls, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

---

## API Summary

| Method & Path | Access | Purpose |
| :--- | :--- | :--- |
| `GET /` | Public | Serve single-page application |
| `GET /health`, `GET /api/health` | Public | Readiness & SQLite connectivity check (`SELECT 1`) |
| `POST /api/register` | Public (if `ALLOW_REGISTRATION=true`) | Create company & owner account; issues session token + cookies |
| `POST /api/login` | Public | Authenticate user; issues session token + cookies |
| `POST /api/logout` | Authenticated | Revoke current session signature and clear cookies |
| `GET /api/me` | Authenticated | Current user profile & company name |
| `GET /api/overview` | Authenticated | Role-scoped business or technician job metrics |
| `GET /api/activity` | Owner / Dispatcher | Recent jobs, customers, estimates, and invoices |
| `GET /api/staff` | Authenticated | List active company staff |
| `POST /api/staff` | Owner | Create dispatcher or technician account |
| `GET /api/customers` | Owner / Dispatcher | Search/list customers (`LIKE` wildcards escaped) |
| `POST /api/customers`, `PUT /api/customers/{id}` | Owner / Dispatcher | Create or update customer records |
| `GET /api/jobs` | Authenticated | List company jobs (technicians see assigned jobs only) |
| `POST /api/jobs`, `PUT /api/jobs/{id}` | Owner / Dispatcher | Create or update jobs |
| `PATCH /api/jobs/{id}/status` | Owner / Dispatcher / Assigned Tech | Update job status |
| `GET /api/jobs/{id}/notes`, `POST /api/jobs/{id}/notes` | Owner / Dispatcher / Assigned Tech | View or append job notes |
| `GET /api/services` | Authenticated | List service catalog |
| `POST /api/services`, `PUT /api/services/{id}` | Owner / Dispatcher | Create or update flat-rate services |
| `GET /api/documents/{kind}` | Owner / Dispatcher | List `estimates` or `invoices` |
| `POST /api/documents/{kind}` | Owner / Dispatcher | Create `estimates` or `invoices` |
| `PATCH /api/documents/{kind}/{id}/status` | Owner / Dispatcher | Update estimate/invoice status |

### Example API Usage

```bash
# Register a company and store bearer token
TOKEN=$(curl -sS -X POST http://127.0.0.1:8125/api/register \
  -H 'Content-Type: application/json' \
  -d '{"company":"Acme Services","name":"Alex Smith","email":"alex@acme.example","password":"StrongPassword123!"}' \
  | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')

# Query workspace profile
curl -sS http://127.0.0.1:8125/api/me -H "Authorization: Bearer $TOKEN"
```

---

## Testing & Verification

```bash
pytest -v
python3 -m unittest -v test_snapshot.py
ruff check .
bandit -r app snapshot.py
node --check app/static/app.js
APP_SECRET=local-check-placeholder-at-least-32-chars docker compose config >/dev/null
```

Automated CI runs all of these checks plus `docker build` via [`.github/workflows/tests.yml`](.github/workflows/tests.yml).

---

## Backup, Recovery, and Rate Limits

### Backup and Recovery Drill

Run from the repository root on the Docker host. Choose a private directory outside the repository and keep archives encrypted at rest:

```sh
(
  set -eu
  umask 077
  folder=$(mktemp -d "$HOME/fieldforge-backup.XXXXXXXX")
  docker compose exec -T web python - backup < snapshot.py > "$folder/snapshot.zip"
  python3 snapshot.py restore "$folder/snapshot.zip" "$folder/recovered"
  printf 'Verified snapshot in %s\n' "$folder"
)
```

Restore only trusted archives. `snapshot.py restore` requires a fresh destination directory and validates archive entries against Zip Slip, symlinks, SHA-256 manifest checksums, SQLite `PRAGMA integrity_check`, and `PRAGMA foreign_key_check`.

### Upgrading Existing Deployments (v0.2+)

Existing tables and data in the `fieldforge_data` volume are preserved on upgrade. Back up `/data/fieldforge.db` before rebuilding, keep `.env` intact, and never run `docker compose down -v` unless wiping all data intentionally.

### Sign-in Limits

Each client IP address has a fixed one-minute allowance of **30 sign-in attempts** and **10 registrations**. The server returns HTTP `429` with `Retry-After` when exhausted. When running behind a reverse proxy, keep `--forwarded-allow-ips` restricted to the trusted proxy address and enforce edge rate limits at the proxy as well.

---

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale, and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law, or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.
