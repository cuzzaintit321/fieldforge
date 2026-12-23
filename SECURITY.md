# Security Policy

## Supported Versions

Security fixes are applied to the latest state of the `main` branch.

| Version / Branch | Supported |
| :--- | :--- |
| `main` (v0.2.x) | Yes |
| Older commits | No |

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities, exploit payloads, or sensitive configuration flaws.

Report security findings privately using one of the following channels:

1. **GitHub Private Vulnerability Reporting** via the repository's **Security** tab (if enabled).
2. Direct contact with the maintainer through [jasonpauledwards.com](https://jasonpauledwards.com/).

Please include:
- A clear description of the vulnerability and affected component/endpoint
- Steps to reproduce or minimal proof-of-concept
- Potential impact (e.g., cross-tenant access, privilege escalation, XSS, CSRF)

## Security Architecture & Guarantees

FieldForge enforces the following controls by design:
- **Fail-Closed Secrets**: Production startup (`APP_ENV=production` or non-dev/non-test) requires `APP_SECRET` to be at least 32 characters and non-placeholder.
- **Session & Cookie Protection**: Passwords use PBKDF2-HMAC-SHA256 (`310,000` iterations, random 16-byte salt) with constant-time dummy verification on unknown emails. Browser sessions use `HttpOnly`, `SameSite=Lax` cookies with double-submit `X-CSRF-Token` + `Origin` verification on state-changing requests. Logout revokes individual token signatures in SQLite.
- **Tenant Isolation**: Every domain table carries `company_id`, enforced on every query and foreign-key link check; technicians are restricted to assigned jobs and their notes.
- **Injection & XSS Prevention**: All SQL queries use parameterized `?` placeholders and static query maps; the frontend builds all DOM nodes via `document.createElement` / `textContent` under a strict `Content-Security-Policy` (`script-src 'self'`).
- **Archive & Path Safety**: `snapshot.py` enforces path containment (`.resolve().is_relative_to(...)`), rejects symlinks and Zip Slip traversal, and validates SHA-256 manifest checksums and SQLite integrity/foreign-key pragmas.
- **Container Hardening**: Runs as non-root UID `10001` (`fieldforge`) with `read_only: true`, `no-new-privileges:true`, and `cap_drop: [ALL]` in `compose.yaml`.
