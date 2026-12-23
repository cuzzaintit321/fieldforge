# Contributing to FieldForge

Thank you for your interest in improving FieldForge. Before contributing, please review [LICENSE](LICENSE) and [SECURITY.md](SECURITY.md) — original proprietary material in this repository is reserved to Jason Paul Edwards, and contributions are subject to repository licensing terms.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pip install ruff bandit pip-audit
```

Run the application locally in development mode:

```bash
export APP_ENV=development
export DATABASE_PATH="$PWD/dev.db"
export APP_SECRET="$(python3 -c 'import secrets; print(secrets.token_urlsafe(48))')"
uvicorn app.main:app --reload
```

## Required Checks Before Opening a Pull Request

All pull requests should pass the full local verification suite:

```bash
pytest -v
python3 -m unittest -v test_snapshot.py
ruff check .
bandit -r app snapshot.py
pip-audit -r requirements.txt
node --check app/static/app.js
APP_SECRET=local-check-placeholder-at-least-32-chars docker compose config >/dev/null
```

## Coding & Security Guidelines

- Keep changes focused and add regression tests in `tests/` (or `test_snapshot.py`) for any bug fix or security hardening.
- Never introduce SQL string interpolation, `innerHTML` / `document.write`, inline HTML event handlers, or hardcoded secrets.
- Verify tenant isolation (`company_id`) and role checks (`owner`, `dispatcher`, `technician`) for every API route.
- Never commit `.env`, SQLite `*.db*` files, virtual environments, or real credentials.
