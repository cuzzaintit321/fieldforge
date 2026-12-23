# Changelog

All notable changes to FieldForge are documented in this file.

## [Unreleased] - Production Hardening

### Security
- Fail closed at startup when `APP_SECRET` is missing, shorter than 32 characters, or set to a placeholder/test value in production mode (`resolve_secret`).
- Replaced all SQL f-string table interpolations in `app/main.py` with static query lookup maps (`_OWNED_SELECT_SQL`, `_DOCUMENT_LIST_SQL`, `_DOCUMENT_STATUS_SQL`).
- Replaced all `innerHTML`, `document.write`, inline event attributes (`onclick`/`onchange`/`oninput`), and inline `style` strings in `app/static/app.js` and `app/static/index.html` with safe DOM creation (`document.createElement` / `textContent`) and `addEventListener`.
- Switched browser SPA authentication from `localStorage` bearer tokens to `HttpOnly`, `SameSite=Lax`, configurable `Secure` cookies (`ff_session`) with double-submit `X-CSRF-Token` (`ff_csrf`) and `Origin` validation on mutating cookie-authenticated requests while preserving `Authorization: Bearer` API compatibility.
- Added strict HTTP security response headers including `Content-Security-Policy` (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store` on `/api/*` and `/health`.
- Added explicit `CORS_ORIGINS` configuration that rejects `*` when credentials are enabled.
- Restricted `GET /api/customers` to dispatchers/owners (`ManagerUser`) and escaped SQL `LIKE` wildcard characters (`%`, `_`, `\`).
- Added constant-time dummy PBKDF2 password verification when logging in with an unknown email to prevent timing enumeration.
- Hardened `snapshot.py` archive restoration against Zip Slip traversal, duplicate archive entries, oversized manifests, and symlink entries.
- Upgraded pinned dependencies in `requirements.txt` to resolve known advisories reported by `pip-audit`.

### Reliability & Ops
- Replaced deprecated `@app.on_event("startup")` with FastAPI `lifespan` management including `PRAGMA wal_checkpoint(TRUNCATE)` on graceful shutdown.
- Added `GET /health` alongside `GET /api/health`, both verifying SQLite connectivity (`SELECT 1`).
- Added `.dockerignore`, added `HEALTHCHECK` and `APP_ENV=production` to `Dockerfile`, and hardened `compose.yaml` (`no-new-privileges`, `cap_drop: [ALL]`, `read_only: true`, `/tmp` tmpfs).
- Added comprehensive unit, integration, and security regression tests in `tests/test_app.py` and `test_snapshot.py`.
- Expanded `.github/workflows/tests.yml` with `ruff`, `bandit`, `node --check`, `unittest`, and `docker compose config` validation.
- Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and `docs/ARCHITECTURE.md`.

### Bug Fixes
- Fixed technician job status updates in `app/static/app.js` calling `/api/documents/jobs/{id}/status` instead of `PATCH /api/jobs/{id}/status`.
- Added whitespace-trimmed validation on required text fields and email validation on staff creation.

## [0.2.0]

### Added
- Month-view dispatch calendar, service catalog, and per-job notes with author history.
- Verified online SQLite backup and restore utility (`snapshot.py` and `test_snapshot.py`).
- Per-session logout revocation (`revoked_sessions`) and cross-worker SQLite auth rate limiting (`login_windows`).
- Automated regression test suite and CI workflow.
