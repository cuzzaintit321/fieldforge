"""FieldForge: multi-tenant field service management MVP."""
import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import sys
import time
from contextlib import asynccontextmanager, contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

logger = logging.getLogger("fieldforge")

ROOT = Path(__file__).resolve().parent
STATIC_DIR = (ROOT / "static").resolve()
INDEX_HTML = (STATIC_DIR / "index.html").resolve()
DB_PATH = os.getenv("DATABASE_PATH", "/data/fieldforge.db")

SESSION_COOKIE = "ff_session"
CSRF_COOKIE = "ff_csrf"
SESSION_TTL_SECONDS = 60 * 60 * 24 * 7

_PLACEHOLDER_SECRETS = {
    "replace_with_a_random_secret",
    "test-secret-please-do-not-use-in-production",
    "changeme",
    "secret",
    "dev-secret",
}

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _is_truthy(val: str | None, default: bool = False) -> bool:
    if val is None or not val.strip():
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def resolve_secret(
    secret: str | None = None,
    app_env: str | None = None,
) -> str:
    """Resolve signing secret, failing closed in production when missing or weak."""
    raw_secret = (os.getenv("APP_SECRET", "") if secret is None else secret).strip()
    env = (os.getenv("APP_ENV", "") if app_env is None else app_env).strip().lower()
    in_pytest = "pytest" in sys.modules or bool(os.getenv("PYTEST_CURRENT_TEST"))
    is_non_prod = env in {"development", "dev", "test", "testing"} or (not env and in_pytest)

    if not is_non_prod:
        if (
            not raw_secret
            or len(raw_secret) < 32
            or raw_secret.lower() in _PLACEHOLDER_SECRETS
        ):
            raise RuntimeError(
                "APP_SECRET must be set to a random value of at least 32 characters in production"
            )
        return raw_secret

    if raw_secret:
        return raw_secret

    logger.warning("APP_SECRET is not set in %s mode; using ephemeral secret", env or "test")
    return secrets.token_urlsafe(48)


def parse_cors_origins(raw: str | None = None) -> list[str]:
    """Parse explicit CORS origins, rejecting wildcard origins with credentials."""
    value = os.getenv("CORS_ORIGINS", "") if raw is None else raw
    origins = [item.strip().rstrip("/") for item in value.split(",") if item.strip()]
    if "*" in origins:
        raise RuntimeError("CORS_ORIGINS must not contain '*' when credentials are enabled")
    return origins


SECRET = resolve_secret()
ALLOW_REGISTRATION = _is_truthy(os.getenv("ALLOW_REGISTRATION"), default=True)
CORS_ORIGINS = parse_cors_origins()

_OWNED_SELECT_SQL: dict[str, str] = {
    "customers": "SELECT * FROM customers WHERE id=? AND company_id=?",
    "jobs": "SELECT * FROM jobs WHERE id=? AND company_id=?",
    "estimates": "SELECT * FROM estimates WHERE id=? AND company_id=?",
    "invoices": "SELECT * FROM invoices WHERE id=? AND company_id=?",
    "services": "SELECT * FROM services WHERE id=? AND company_id=?",
    "users": "SELECT * FROM users WHERE id=? AND company_id=? AND active=1",
}

_DOCUMENT_LIST_SQL: dict[str, str] = {
    "estimates": (
        "SELECT d.*, c.name AS customer_name FROM estimates d "
        "JOIN customers c ON c.id=d.customer_id AND c.company_id=d.company_id "
        "WHERE d.company_id=? ORDER BY d.id DESC LIMIT 500"
    ),
    "invoices": (
        "SELECT d.*, c.name AS customer_name FROM invoices d "
        "JOIN customers c ON c.id=d.customer_id AND c.company_id=d.company_id "
        "WHERE d.company_id=? ORDER BY d.id DESC LIMIT 500"
    ),
}

_DOCUMENT_STATUS_SQL: dict[str, str] = {
    "estimates": "UPDATE estimates SET status=? WHERE id=? AND company_id=?",
    "invoices": "UPDATE invoices SET status=? WHERE id=? AND company_id=?",
}

_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)


@contextmanager
def db():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=20, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=20000")
    try:
        yield conn
    except BaseException:
        if conn.in_transaction:
            conn.rollback()
        raise
    finally:
        conn.close()


def init_db():
    with db() as c:
        c.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            CREATE TABLE IF NOT EXISTS login_windows(bucket TEXT PRIMARY KEY, window INTEGER NOT NULL, hits INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS login_windows_age ON login_windows(window);
            CREATE TABLE IF NOT EXISTS revoked_sessions(signature TEXT PRIMARY KEY, expires INTEGER NOT NULL);
            CREATE INDEX IF NOT EXISTS revoked_expiry ON revoked_sessions(expires);
            CREATE TABLE IF NOT EXISTS companies(id INTEGER PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id), email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','dispatcher','technician')), active INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS customers(id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id), name TEXT NOT NULL, email TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '', address TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS jobs(id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id), customer_id INTEGER NOT NULL REFERENCES customers(id), title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'scheduled' CHECK(status IN ('scheduled','in_progress','completed','canceled')), scheduled_at TEXT, assigned_to INTEGER REFERENCES users(id), price_cents INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS estimates(id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id), customer_id INTEGER NOT NULL REFERENCES customers(id), job_id INTEGER REFERENCES jobs(id), title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', amount_cents INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','sent','accepted','declined')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS invoices(id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id), customer_id INTEGER NOT NULL REFERENCES customers(id), job_id INTEGER REFERENCES jobs(id), title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', amount_cents INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'draft' CHECK(status IN ('draft','sent','paid','void')), due_date TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id), name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', price_cents INTEGER NOT NULL DEFAULT 0, duration_minutes INTEGER NOT NULL DEFAULT 60, active INTEGER NOT NULL DEFAULT 1);
            CREATE TABLE IF NOT EXISTS job_notes(id INTEGER PRIMARY KEY, company_id INTEGER NOT NULL REFERENCES companies(id), job_id INTEGER NOT NULL REFERENCES jobs(id), author_id INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE INDEX IF NOT EXISTS idx_job_notes ON job_notes(company_id,job_id,created_at);
            CREATE INDEX IF NOT EXISTS idx_services_company ON services(company_id);
            CREATE INDEX IF NOT EXISTS idx_customers_company ON customers(company_id);
            CREATE INDEX IF NOT EXISTS idx_jobs_company_date ON jobs(company_id,scheduled_at);
            CREATE INDEX IF NOT EXISTS idx_invoices_company ON invoices(company_id);
            """
        )


def shutdown_db():
    if not Path(DB_PATH).exists():
        return
    try:
        with db() as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        logger.warning("SQLite WAL checkpoint skipped during shutdown", exc_info=True)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    try:
        yield
    finally:
        shutdown_db()


app = FastAPI(title="FieldForge", version="0.2.1", docs_url=None, redoc_url=None, lifespan=lifespan)

if CORS_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token"],
    )


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Content-Security-Policy", _CSP_POLICY)
    if request.url.path.startswith("/api/") or request.url.path == "/health":
        response.headers.setdefault("Cache-Control", "no-store")
    return response


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def index():
    if not INDEX_HTML.is_relative_to(STATIC_DIR):
        raise HTTPException(404, "Page not found")
    return FileResponse(INDEX_HTML)


def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 310_000)
    return f"{salt.hex()}:{digest.hex()}"


_DUMMY_HASH = hash_password(secrets.token_hex(16))


def check_password(pw: str, stored: str) -> bool:
    try:
        salt, _ = stored.split(":")
        return hmac.compare_digest(hash_password(pw, bytes.fromhex(salt)), stored)
    except (ValueError, TypeError):
        return False


def token_for(user_id: int, company_id: int) -> str:
    payload = {
        "nonce": secrets.token_hex(16),
        "uid": user_id,
        "cid": company_id,
        "exp": int(time.time()) + SESSION_TTL_SECONDS,
    }
    raw = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()
    return f"{raw}.{sig}"


def _cookie_secure(request: Request) -> bool:
    setting = os.getenv("COOKIE_SECURE", "auto").strip().lower()
    if setting in {"1", "true", "yes", "on"}:
        return True
    if setting in {"0", "false", "no", "off"}:
        return False
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return request.url.scheme == "https" or forwarded_proto == "https"


def _set_auth_cookies(response: Response, request: Request, token: str) -> None:
    secure = _cookie_secure(request)
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        SESSION_COOKIE,
        token,
        max_age=SESSION_TTL_SECONDS,
        httponly=True,
        samesite="lax",
        secure=secure,
        path="/",
    )
    response.set_cookie(
        CSRF_COOKIE,
        csrf_token,
        max_age=SESSION_TTL_SECONDS,
        httponly=False,
        samesite="lax",
        secure=secure,
        path="/",
    )


def _clear_auth_cookies(response: Response, request: Request) -> None:
    secure = _cookie_secure(request)
    response.delete_cookie(SESSION_COOKIE, path="/", secure=secure, samesite="lax", httponly=True)
    response.delete_cookie(CSRF_COOKIE, path="/", secure=secure, samesite="lax")


def _origin_matches_request(origin: str, request: Request) -> bool:
    parsed = urlsplit(origin.strip())
    if not parsed.scheme or not parsed.netloc:
        return False
    normalized = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    if normalized in {o.lower() for o in CORS_ORIGINS}:
        return True
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    expected_scheme = forwarded_proto or request.url.scheme.lower()
    expected_host = (request.headers.get("host") or request.url.netloc).strip().lower()
    return parsed.scheme.lower() == expected_scheme and parsed.netloc.lower() == expected_host


def _verify_cookie_csrf(request: Request) -> None:
    if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
        return
    csrf_cookie = request.cookies.get(CSRF_COOKIE, "")
    csrf_header = request.headers.get("x-csrf-token", "")
    if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
        raise HTTPException(403, "CSRF validation failed")
    origin = request.headers.get("origin")
    if origin and not _origin_matches_request(origin, request):
        raise HTTPException(403, "Origin validation failed")


def auth(request: Request):
    auth_header = request.headers.get("authorization")
    if auth_header is not None:
        if not auth_header.startswith("Bearer "):
            raise HTTPException(401, "Please sign in")
        raw_token = auth_header[7:]
        via_cookie = False
    else:
        raw_token = request.cookies.get(SESSION_COOKIE, "")
        if not raw_token:
            raise HTTPException(401, "Please sign in")
        via_cookie = True

    try:
        raw, sig = raw_token.split(".")
        valid = hmac.new(SECRET.encode(), raw.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(valid, sig):
            raise ValueError()
        payload = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
        if not isinstance(payload, dict):
            raise TypeError()
        uid = payload["uid"]
        cid = payload["cid"]
        exp = payload["exp"]
        if not all(isinstance(v, int) and not isinstance(v, bool) for v in (uid, cid, exp)):
            raise TypeError()
        if exp <= time.time():
            raise ValueError()
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        raise HTTPException(401, "Session expired")

    if via_cookie:
        _verify_cookie_csrf(request)

    with db() as c:
        if c.execute("SELECT 1 FROM revoked_sessions WHERE signature=?", (sig,)).fetchone():
            raise HTTPException(401, "Signed out")
        request.state.session_signature = sig
        request.state.session_expiry = exp
        row = c.execute(
            "SELECT id,company_id,name,email,role FROM users WHERE id=? AND company_id=? AND active=1",
            (uid, cid),
        ).fetchone()
    if not row:
        raise HTTPException(401, "Account not found")
    return dict(row)


CurrentUser = Annotated[dict, Depends(auth)]


def manager(user: CurrentUser):
    if user["role"] == "technician":
        raise HTTPException(403, "Dispatcher or owner access required")
    return user


def owner(user: CurrentUser):
    if user["role"] != "owner":
        raise HTTPException(403, "Owner access required")
    return user


ManagerUser = Annotated[dict, Depends(manager)]
OwnerUser = Annotated[dict, Depends(owner)]


def one(c, query, args=()):
    r = c.execute(query, args).fetchone()
    if r is None:
        raise HTTPException(404, "Record not found")
    return dict(r)


def owned(c, table: str, record_id: int, cid: int):
    query = _OWNED_SELECT_SQL.get(table)
    if query is None:
        raise ValueError(f"Unsupported table: {table}")
    return one(c, query, (record_id, cid))


def validate_link(c, table: str, record_id: int | None, cid: int):
    if record_id is not None:
        owned(c, table, record_id, cid)


def clean_email(e: str) -> str:
    return e.strip().lower()


def _strip_required(v: str, min_len: int = 1, label: str = "Field") -> str:
    cleaned = v.strip()
    if len(cleaned) < min_len:
        raise ValueError(f"{label} must be at least {min_len} character(s)")
    return cleaned


def _validate_email(v: str) -> str:
    cleaned = clean_email(v)
    if not EMAIL_RE.match(cleaned):
        raise ValueError("Invalid email")
    return cleaned


class Register(BaseModel):
    company: str = Field(min_length=2, max_length=100)
    name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=10, max_length=200)

    @field_validator("company")
    @classmethod
    def check_company(cls, v: str) -> str:
        return _strip_required(v, 2, "Company name")

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _strip_required(v, 2, "Name")

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email(v)


def reserve_attempt(address, purpose, secret, limit):
    # Fixed one-minute windows shared across workers. Persist only keyed digests.
    now = int(time.time())
    window = now // 60
    bucket = hmac.digest(secret.encode(), (purpose + ":" + address).encode(), "sha256").hex()
    with db() as c:
        c.execute("DELETE FROM login_windows WHERE window < ?", (window,))
        row = c.execute(
            """
            INSERT INTO login_windows VALUES (?, ?, 1)
            ON CONFLICT(bucket) DO UPDATE SET
                hits=CASE WHEN window=excluded.window THEN hits+1 ELSE 1 END,
                window=excluded.window
            RETURNING hits
            """,
            (bucket, window),
        ).fetchone()
    return 60 - now % 60 if row[0] > limit else 0


def check_limit(request: Request, purpose: str, limit: int):
    retry = reserve_attempt(request.client.host if request.client else "unknown", purpose, SECRET, limit)
    if retry:
        raise HTTPException(429, "Too many attempts", headers={"Retry-After": str(retry)})


class Login(BaseModel):
    email: str = Field(max_length=200)
    password: str = Field(max_length=200)


@app.post("/api/register")
def register(data: Register, request: Request, response: Response):
    if not ALLOW_REGISTRATION:
        raise HTTPException(403, "Registration is disabled")
    check_limit(request, "register", 10)
    with db() as c:
        try:
            c.execute("BEGIN IMMEDIATE")
            cid = c.execute("INSERT INTO companies(name) VALUES (?)", (data.company,)).lastrowid
            uid = c.execute(
                "INSERT INTO users(company_id,email,name,password_hash,role) VALUES (?,?,?,?,?)",
                (cid, data.email, data.name, hash_password(data.password), "owner"),
            ).lastrowid
            c.execute("COMMIT")
        except sqlite3.IntegrityError:
            c.execute("ROLLBACK")
            raise HTTPException(409, "Email already registered")
    tok = token_for(uid, cid)
    _set_auth_cookies(response, request, tok)
    return {"token": tok}


@app.post("/api/login")
def login(data: Login, request: Request, response: Response):
    check_limit(request, "login", 30)
    with db() as c:
        row = c.execute("SELECT * FROM users WHERE email=? AND active=1", (clean_email(data.email),)).fetchone()
    if not row:
        check_password(data.password, _DUMMY_HASH)
        raise HTTPException(401, "Invalid email or password")
    if not check_password(data.password, row["password_hash"]):
        raise HTTPException(401, "Invalid email or password")
    tok = token_for(row["id"], row["company_id"])
    _set_auth_cookies(response, request, tok)
    return {"token": tok}


@app.post("/api/logout")
def logout(request: Request, response: Response, _user: CurrentUser):
    with db() as c:
        c.execute("DELETE FROM revoked_sessions WHERE expires<=?", (int(time.time()),))
        c.execute(
            "INSERT OR IGNORE INTO revoked_sessions VALUES (?,?)",
            (request.state.session_signature, request.state.session_expiry),
        )
    _clear_auth_cookies(response, request)
    return {"ok": True}


@app.get("/api/me")
def me(u: CurrentUser):
    with db() as c:
        company = one(c, "SELECT name FROM companies WHERE id=?", (u["company_id"],))
    return {**u, "company": company["name"]}


class StaffIn(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    email: str = Field(min_length=5, max_length=200)
    password: str = Field(min_length=10, max_length=200)
    role: Literal["dispatcher", "technician"] = "technician"

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _strip_required(v, 2, "Name")

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        return _validate_email(v)


@app.get("/api/staff")
def staff(u: CurrentUser):
    with db() as c:
        rows = c.execute(
            "SELECT id,name,email,role FROM users WHERE company_id=? AND active=1 ORDER BY name",
            (u["company_id"],),
        ).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/staff", status_code=201)
def create_staff(data: StaffIn, u: OwnerUser):
    with db() as c:
        try:
            cur = c.execute(
                "INSERT INTO users(company_id,name,email,password_hash,role) VALUES (?,?,?,?,?)",
                (u["company_id"], data.name, data.email, hash_password(data.password), data.role),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(409, "Email already registered")
        return {"id": cur.lastrowid}


class PasswordChange(BaseModel):
    current_password: str = Field(min_length=1, max_length=200)
    new_password: str = Field(min_length=10, max_length=200)


@app.patch("/api/me/password")
def change_password(data: PasswordChange, u: CurrentUser):
    with db() as c:
        row = c.execute(
            "SELECT password_hash FROM users WHERE id=? AND company_id=? AND active=1",
            (u["id"], u["company_id"]),
        ).fetchone()
        if not row or not check_password(data.current_password, row["password_hash"]):
            raise HTTPException(400, "Current password is incorrect")
        c.execute(
            "UPDATE users SET password_hash=? WHERE id=? AND company_id=?",
            (hash_password(data.new_password), u["id"], u["company_id"]),
        )
    return {"ok": True}


class StaffPasswordReset(BaseModel):
    password: str = Field(min_length=10, max_length=200)


@app.patch("/api/staff/{rid}/password")
def reset_staff_password(rid: int, data: StaffPasswordReset, u: OwnerUser):
    with db() as c:
        row = owned(c, "users", rid, u["company_id"])
        if not row:
            raise HTTPException(404, "Staff member not found")
        if row["role"] == "owner":
            raise HTTPException(400, "Use the account password-change endpoint")
        c.execute(
            "UPDATE users SET password_hash=? WHERE id=? AND company_id=?",
            (hash_password(data.password), rid, u["company_id"]),
        )
    return {"ok": True}


@app.delete("/api/staff/{rid}")
def deactivate_staff(rid: int, u: OwnerUser):
    with db() as c:
        row = owned(c, "users", rid, u["company_id"])
        if not row:
            raise HTTPException(404, "Staff member not found")
        if row["role"] == "owner":
            raise HTTPException(400, "The owner account cannot be deactivated")
        c.execute(
            "UPDATE users SET active=0 WHERE id=? AND company_id=?",
            (rid, u["company_id"]),
        )
    return {"ok": True}


class CustomerIn(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    email: str = Field(default="", max_length=200)
    phone: str = Field(default="", max_length=50)
    address: str = Field(default="", max_length=350)
    notes: str = Field(default="", max_length=2000)

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _strip_required(v, 1, "Customer name")


def _escape_like(q: str) -> str:
    return q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@app.get("/api/customers")
def customers(u: ManagerUser, q: str = ""):
    like_term = f"%{_escape_like(q)}%"
    with db() as c:
        rows = c.execute(
            "SELECT * FROM customers WHERE company_id=? AND "
            "(name LIKE ? ESCAPE '\\' OR phone LIKE ? ESCAPE '\\' OR address LIKE ? ESCAPE '\\') "
            "ORDER BY name LIMIT 500",
            (u["company_id"], like_term, like_term, like_term),
        ).fetchall()
    return [dict(x) for x in rows]


@app.post("/api/customers", status_code=201)
def create_customer(data: CustomerIn, u: ManagerUser):
    with db() as c:
        cid = c.execute(
            "INSERT INTO customers(company_id,name,email,phone,address,notes) VALUES (?,?,?,?,?,?)",
            (u["company_id"], data.name, data.email, data.phone, data.address, data.notes),
        ).lastrowid
    return {"id": cid}


@app.put("/api/customers/{rid}")
def update_customer(rid: int, data: CustomerIn, u: ManagerUser):
    with db() as c:
        owned(c, "customers", rid, u["company_id"])
        c.execute(
            "UPDATE customers SET name=?,email=?,phone=?,address=?,notes=? WHERE id=? AND company_id=?",
            (data.name, data.email, data.phone, data.address, data.notes, rid, u["company_id"]),
        )
    return {"ok": True}


class JobIn(BaseModel):
    customer_id: int
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=5000)
    scheduled_at: str | None = None
    assigned_to: int | None = None
    price_cents: int = Field(default=0, ge=0, le=100_000_000)
    status: Literal["scheduled", "in_progress", "completed", "canceled"] = "scheduled"

    @field_validator("title")
    @classmethod
    def check_title(cls, v: str) -> str:
        return _strip_required(v, 1, "Job title")

    @field_validator("scheduled_at")
    @classmethod
    def check_date(cls, v: str | None) -> str | None:
        if v:
            try:
                datetime.fromisoformat(v)
            except ValueError:
                raise ValueError("Invalid schedule date")
        return v or None


@app.get("/api/jobs")
def jobs(u: CurrentUser):
    with db() as c:
        sql = (
            "SELECT j.*,c.name AS customer_name,c.address AS customer_address,s.name AS staff_name "
            "FROM jobs j "
            "JOIN customers c ON c.id=j.customer_id AND c.company_id=j.company_id "
            "LEFT JOIN users s ON s.id=j.assigned_to AND s.company_id=j.company_id "
            "WHERE j.company_id=?"
        )
        args: list[int] = [u["company_id"]]
        if u["role"] == "technician":
            sql += " AND j.assigned_to=?"
            args.append(u["id"])
        rows = c.execute(sql + " ORDER BY COALESCE(j.scheduled_at,'9999') ASC,j.id DESC LIMIT 1000", args).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/jobs", status_code=201)
def create_job(data: JobIn, u: ManagerUser):
    with db() as c:
        validate_link(c, "customers", data.customer_id, u["company_id"])
        if data.assigned_to is not None:
            validate_link(c, "users", data.assigned_to, u["company_id"])
        rid = c.execute(
            "INSERT INTO jobs(company_id,customer_id,title,description,scheduled_at,assigned_to,price_cents,status) VALUES (?,?,?,?,?,?,?,?)",
            (
                u["company_id"],
                data.customer_id,
                data.title,
                data.description,
                data.scheduled_at,
                data.assigned_to,
                data.price_cents,
                data.status,
            ),
        ).lastrowid
    return {"id": rid}


@app.put("/api/jobs/{rid}")
def update_job(rid: int, data: JobIn, u: ManagerUser):
    with db() as c:
        owned(c, "jobs", rid, u["company_id"])
        validate_link(c, "customers", data.customer_id, u["company_id"])
        if data.assigned_to is not None:
            validate_link(c, "users", data.assigned_to, u["company_id"])
        c.execute(
            "UPDATE jobs SET customer_id=?,title=?,description=?,scheduled_at=?,assigned_to=?,price_cents=?,status=? WHERE id=? AND company_id=?",
            (
                data.customer_id,
                data.title,
                data.description,
                data.scheduled_at,
                data.assigned_to,
                data.price_cents,
                data.status,
                rid,
                u["company_id"],
            ),
        )
    return {"ok": True}


class JobStatus(BaseModel):
    status: Literal["scheduled", "in_progress", "completed", "canceled"]


@app.patch("/api/jobs/{rid}/status")
def job_status(rid: int, data: JobStatus, u: CurrentUser):
    with db() as c:
        record = owned(c, "jobs", rid, u["company_id"])
        if u["role"] == "technician" and record["assigned_to"] != u["id"]:
            raise HTTPException(403, "Not assigned to this job")
        c.execute("UPDATE jobs SET status=? WHERE id=? AND company_id=?", (data.status, rid, u["company_id"]))
    return {"ok": True}


class DocumentIn(BaseModel):
    customer_id: int
    job_id: int | None = None
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    amount_cents: int = Field(ge=0, le=100_000_000)
    due_date: str | None = None

    @field_validator("title")
    @classmethod
    def check_title(cls, v: str) -> str:
        return _strip_required(v, 1, "Document title")


@app.get("/api/documents/{kind}")
def documents(kind: Literal["estimates", "invoices"], u: CurrentUser):
    if u["role"] == "technician":
        raise HTTPException(403, "Access restricted")
    query = _DOCUMENT_LIST_SQL[kind]
    with db() as c:
        rows = c.execute(query, (u["company_id"],)).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/documents/{kind}", status_code=201)
def create_document(kind: Literal["estimates", "invoices"], data: DocumentIn, u: ManagerUser):
    if data.due_date:
        try:
            date.fromisoformat(data.due_date)
        except ValueError:
            raise HTTPException(422, "Invalid due date")
    with db() as c:
        validate_link(c, "customers", data.customer_id, u["company_id"])
        if data.job_id is not None:
            job = owned(c, "jobs", data.job_id, u["company_id"])
            if job["customer_id"] != data.customer_id:
                raise HTTPException(422, "Job belongs to another customer")
        if kind == "invoices":
            rid = c.execute(
                "INSERT INTO invoices(company_id,customer_id,job_id,title,description,amount_cents,due_date) VALUES (?,?,?,?,?,?,?)",
                (u["company_id"], data.customer_id, data.job_id, data.title, data.description, data.amount_cents, data.due_date),
            ).lastrowid
        else:
            rid = c.execute(
                "INSERT INTO estimates(company_id,customer_id,job_id,title,description,amount_cents) VALUES (?,?,?,?,?,?)",
                (u["company_id"], data.customer_id, data.job_id, data.title, data.description, data.amount_cents),
            ).lastrowid
    return {"id": rid}


class DocStatus(BaseModel):
    status: str


@app.patch("/api/documents/{kind}/{rid}/status")
def document_status(kind: Literal["estimates", "invoices"], rid: int, data: DocStatus, u: ManagerUser):
    allowed = {"invoices": {"draft", "sent", "paid", "void"}, "estimates": {"draft", "sent", "accepted", "declined"}}
    if data.status not in allowed[kind]:
        raise HTTPException(422, "Invalid status")
    update_sql = _DOCUMENT_STATUS_SQL[kind]
    with db() as c:
        owned(c, kind, rid, u["company_id"])
        c.execute(update_sql, (data.status, rid, u["company_id"]))
    return {"ok": True}


@app.get("/api/overview")
def overview(u: CurrentUser):
    cid = u["company_id"]
    with db() as c:
        if u["role"] == "technician":
            jobs_count = c.execute(
                "SELECT count(*) FROM jobs WHERE company_id=? AND assigned_to=? AND status NOT IN ('completed','canceled')",
                (cid, u["id"]),
            ).fetchone()[0]
            done = c.execute(
                "SELECT count(*) FROM jobs WHERE company_id=? AND assigned_to=? AND status='completed'",
                (cid, u["id"]),
            ).fetchone()[0]
            return {"active_jobs": jobs_count, "completed_jobs": done}
        return {
            "customers": c.execute("SELECT count(*) FROM customers WHERE company_id=?", (cid,)).fetchone()[0],
            "active_jobs": c.execute(
                "SELECT count(*) FROM jobs WHERE company_id=? AND status NOT IN ('completed','canceled')", (cid,)
            ).fetchone()[0],
            "unpaid_cents": c.execute(
                "SELECT COALESCE(sum(amount_cents),0) FROM invoices WHERE company_id=? AND status='sent'", (cid,)
            ).fetchone()[0],
            "paid_cents": c.execute(
                "SELECT COALESCE(sum(amount_cents),0) FROM invoices WHERE company_id=? AND status='paid'", (cid,)
            ).fetchone()[0],
        }


def _health_payload():
    try:
        with db() as c:
            c.execute("SELECT 1").fetchone()
        return {"status": "ok", "database": "ok"}
    except sqlite3.Error:
        return JSONResponse({"status": "error", "database": "unavailable"}, status_code=503)


@app.get("/api/health")
def api_health():
    return _health_payload()


@app.get("/health")
def health():
    return _health_payload()


# Additional operational tools, added without changing existing table layouts.
class ServiceIn(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    description: str = Field(default="", max_length=2000)
    price_cents: int = Field(default=0, ge=0, le=100_000_000)
    duration_minutes: int = Field(default=60, ge=5, le=1440)
    active: bool = True

    @field_validator("name")
    @classmethod
    def check_name(cls, v: str) -> str:
        return _strip_required(v, 1, "Service name")


@app.get("/api/services")
def list_services(u: CurrentUser):
    with db() as c:
        return [
            dict(r)
            for r in c.execute(
                "SELECT * FROM services WHERE company_id=? ORDER BY active DESC,name", (u["company_id"],)
            ).fetchall()
        ]


@app.post("/api/services", status_code=201)
def create_service(data: ServiceIn, u: ManagerUser):
    with db() as c:
        rid = c.execute(
            "INSERT INTO services(company_id,name,description,price_cents,duration_minutes,active) VALUES (?,?,?,?,?,?)",
            (u["company_id"], data.name, data.description, data.price_cents, data.duration_minutes, int(data.active)),
        ).lastrowid
    return {"id": rid}


@app.put("/api/services/{rid}")
def edit_service(rid: int, data: ServiceIn, u: ManagerUser):
    with db() as c:
        owned(c, "services", rid, u["company_id"])
        c.execute(
            "UPDATE services SET name=?,description=?,price_cents=?,duration_minutes=?,active=? WHERE company_id=? AND id=?",
            (data.name, data.description, data.price_cents, data.duration_minutes, int(data.active), u["company_id"], rid),
        )
    return {"ok": True}


class NoteIn(BaseModel):
    body: str = Field(min_length=1, max_length=3000)

    @field_validator("body")
    @classmethod
    def check_body(cls, v: str) -> str:
        return _strip_required(v, 1, "Note body")


def accessible_job(c, job_id, u):
    job = owned(c, "jobs", job_id, u["company_id"])
    if u["role"] == "technician" and job["assigned_to"] != u["id"]:
        raise HTTPException(403, "Not assigned to this job")
    return job


@app.get("/api/jobs/{rid}/notes")
def get_notes(rid: int, u: CurrentUser):
    with db() as c:
        accessible_job(c, rid, u)
        return [
            dict(r)
            for r in c.execute(
                "SELECT n.id,n.body,n.created_at,a.name AS author FROM job_notes n "
                "JOIN users a ON a.id=n.author_id AND a.company_id=n.company_id "
                "WHERE n.job_id=? AND n.company_id=? ORDER BY n.id DESC LIMIT 200",
                (rid, u["company_id"]),
            ).fetchall()
        ]


@app.post("/api/jobs/{rid}/notes", status_code=201)
def add_note(rid: int, data: NoteIn, u: CurrentUser):
    with db() as c:
        accessible_job(c, rid, u)
        nid = c.execute(
            "INSERT INTO job_notes(company_id,job_id,author_id,body) VALUES (?,?,?,?)",
            (u["company_id"], rid, u["id"], data.body),
        ).lastrowid
    return {"id": nid}


@app.get("/api/activity")
def activity(u: CurrentUser):
    if u["role"] == "technician":
        raise HTTPException(403, "Access restricted")
    with db() as c:
        rows = c.execute(
            """SELECT 'job' AS kind,id,title AS label,created_at FROM jobs WHERE company_id=? UNION ALL
          SELECT 'customer',id,name,created_at FROM customers WHERE company_id=? UNION ALL
          SELECT 'invoice',id,title,created_at FROM invoices WHERE company_id=? UNION ALL
          SELECT 'estimate',id,title,created_at FROM estimates WHERE company_id=?
          ORDER BY created_at DESC,id DESC LIMIT 12""",
            (u["company_id"],) * 4,
        ).fetchall()
        return [dict(x) for x in rows]
