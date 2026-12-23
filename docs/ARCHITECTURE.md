# FieldForge Architecture

## System Overview

FieldForge is a single-deployment, multi-tenant field service management application consisting of a FastAPI HTTP API/static server, an embedded SQLite database (WAL mode), a vanilla JavaScript single-page application, and an offline/online backup utility.

```mermaid
flowchart LR
    Browser["Browser SPA (/static/app.js)"] -->|"HttpOnly ff_session + X-CSRF-Token"| Proxy["Reverse Proxy / Loopback (127.0.0.1:8125)"]
    APIClient["API Client"] -->|"Authorization: Bearer"| Proxy
    Proxy -->|"Uvicorn (--proxy-headers)"| FastAPI["FastAPI App (app/main.py)"]
    FastAPI -->|"Parameterized SQL + company_id scope"| SQLite[("SQLite WAL (/data/fieldforge.db)")]
    Snapshot["snapshot.py"] -->|"Online backup API (read-only URI)"| SQLite
    Snapshot -->|"SHA-256 manifest + ZIP"| Backup["Encrypted Off-host Archive"]
```

## Components

### 1. API & Security Layer ([`app/main.py`](../app/main.py))

- **Lifespan & Database**: Initializes schema, indexes, and SQLite pragmas (`journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=20000`) on startup; checkpoints WAL (`PRAGMA wal_checkpoint(TRUNCATE)`) on shutdown.
- **Secret Management**: `resolve_secret()` requires `APP_SECRET` to be at least 32 non-placeholder characters when `APP_ENV=production` (or outside dev/test), failing closed on misconfiguration.
- **Security Headers Middleware**: Attaches `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Cache-Control: no-store` for `/api/*` and `/health`.
- **Health Probes**: Both `GET /health` and `GET /api/health` execute `SELECT 1` against SQLite and return `503` if the database is unavailable.

### 2. Authentication, Sessions & CSRF

```mermaid
sequenceDiagram
    participant U as Browser / Client
    participant A as FastAPI (/api/login)
    participant D as SQLite (users / revoked_sessions)

    U->>A: POST /api/login (email, password)
    A->>D: Check rate-limit window (login_windows) & lookup active user
    A->>A: Verify PBKDF2-HMAC-SHA256 (or dummy hash if missing)
    A-->>U: 200 JSON {token} + Set-Cookie ff_session (HttpOnly) & ff_csrf
    U->>A: POST /api/jobs (ff_session cookie + X-CSRF-Token header)
    A->>A: Verify HMAC-SHA256 token, expiry, CSRF match, and Origin
    A->>D: Check revoked_sessions & active user status
    A-->>U: 201 Created
```

- **Dual Auth Transport**: Browser sessions use `ff_session` (`HttpOnly`, `SameSite=Lax`, configurable `Secure`) paired with double-submit `ff_csrf` / `X-CSRF-Token` and `Origin` verification on mutating requests. Programmatic clients can authenticate via `Authorization: Bearer <token>`.
- **Session Revocation**: `POST /api/logout` records the token's HMAC signature and expiration timestamp in `revoked_sessions` and clears session cookies.

### 3. Multi-Tenant Data Model

Every tenant-owned table includes `company_id INTEGER NOT NULL REFERENCES companies(id)`:

- `companies` — tenant boundary
- `users` — `owner`, `dispatcher`, `technician` roles scoped to `company_id`
- `customers` — client records (accessible to `owner` and `dispatcher` roles)
- `jobs` — scheduled work linked to `customer_id` and optional `assigned_to` (`users.id`)
- `job_notes` — per-job note history scoped to `company_id` and `job_id`
- `services` — flat-rate service catalog
- `estimates` & `invoices` — quotes and manual-status invoices linked to `customer_id` and optional `job_id`
- `login_windows` & `revoked_sessions` — cross-worker rate-limiting buckets (keyed HMAC digests) and revoked token signatures

All cross-record foreign links (such as assigning a technician or attaching an invoice to a job) verify `company_id` ownership through static SQL maps (`_OWNED_SELECT_SQL`, `_DOCUMENT_LIST_SQL`, `_DOCUMENT_STATUS_SQL`).

### 4. Frontend ([`app/static/`](../app/static/))

- Vanilla HTML/CSS/JS served from `/static` with zero external build tools or `innerHTML`/`document.write` calls.
- All views and modal forms build DOM trees via `document.createElement` and `textContent`.
- Printable invoices and estimates open a fresh window with `w.opener = null` and populate content strictly via DOM text nodes.

### 5. Backup & Recovery ([`snapshot.py`](../snapshot.py))

- Uses SQLite's online `Connection.backup()` API from a read-only URI connection (`?mode=ro`) to create a consistent point-in-time snapshot without locking live writers.
- Verifies `PRAGMA integrity_check` and `PRAGMA foreign_key_check` before archiving with SHA-256 checksums (`manifest.json`).
- `restore` creates a `0700` destination directory, blocks duplicate/symlink/Zip Slip entries via `.resolve().is_relative_to(...)`, validates checksums with `hmac.compare_digest`, and cleans up the target directory on any failure.
