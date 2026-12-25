import atexit
import base64
import hashlib
import hmac
import json
import os
import re
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

from fastapi.testclient import TestClient

_TMP_DIR = tempfile.TemporaryDirectory()
atexit.register(_TMP_DIR.cleanup)
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_PATH"] = str(Path(_TMP_DIR.name) / "test.db")
os.environ["APP_SECRET"] = "test-secret-please-do-not-use-in-production"

from app import main
from app.main import app, parse_cors_origins, resolve_secret


def register(client, email, company):
    with main.db() as c:
        c.execute("DELETE FROM login_windows")
    r = client.post(
        "/api/register",
        json={"company": company, "name": "Test Owner", "email": email, "password": "LongPassword123!"},
    )
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


def test_register_login_and_tenant_isolation():
    with TestClient(app) as c:
        a = register(c, "a@example.test", "Company A")
        b = register(c, "b@example.test", "Company B")
        cu = c.post("/api/customers", headers=a, json={"name": "Alice", "address": "111 Main"})
        assert cu.status_code == 201
        aid = cu.json()["id"]
        assert len(c.get("/api/customers", headers=a).json()) == 1
        assert c.get("/api/customers", headers=b).json() == []
        assert c.put(f"/api/customers/{aid}", headers=b, json={"name": "Hacked"}).status_code == 404
        assert c.post("/api/jobs", headers=b, json={"customer_id": aid, "title": "No access"}).status_code == 404
        j = c.post("/api/jobs", headers=a, json={"customer_id": aid, "title": "Fix pool", "price_cents": 12500})
        assert j.status_code == 201, j.text
        jid = j.json()["id"]
        assert (
            c.post(
                "/api/documents/invoices",
                headers=b,
                json={"customer_id": aid, "job_id": jid, "title": "Stolen", "amount_cents": 100},
            ).status_code
            == 404
        )
        assert (
            c.post(
                "/api/documents/invoices",
                headers=a,
                json={"customer_id": aid, "job_id": jid, "title": "Pool repair", "amount_cents": 12500},
            ).status_code
            == 201
        )
        assert c.get("/api/documents/invoices", headers=b).json() == []
        assert c.get("/api/overview", headers=a).json()["customers"] == 1
        assert c.get("/api/overview", headers=b).json()["customers"] == 0
        login = c.post("/api/login", json={"email": "A@EXAMPLE.TEST", "password": "LongPassword123!"})
        assert login.status_code == 200
        assert c.get("/api/me", headers={"Authorization": "Bearer " + login.json()["token"]}).json()["company"] == "Company A"
        assert c.get("/api/me", headers={"Authorization": "Bearer invalid"}).status_code == 401


def test_password_change_staff_reset_and_deactivation():
    with TestClient(app) as c:
        owner = register(c, "password-owner@example.test", "Password Co")
        staff = c.post(
            "/api/staff",
            headers=owner,
            json={
                "name": "Team Member",
                "email": "team-member@example.test",
                "password": "InitialPassword123",
                "role": "dispatcher",
            },
        )
        assert staff.status_code == 201
        staff_id = staff.json()["id"]

        login = c.post(
            "/api/login",
            json={"email": "team-member@example.test", "password": "InitialPassword123"},
        )
        assert login.status_code == 200
        staff_auth = {"Authorization": "Bearer " + login.json()["token"]}

        wrong = c.patch(
            "/api/me/password",
            headers=staff_auth,
            json={"current_password": "wrong-password", "new_password": "NewPassword123"},
        )
        assert wrong.status_code == 400

        changed = c.patch(
            "/api/me/password",
            headers=staff_auth,
            json={"current_password": "InitialPassword123", "new_password": "NewPassword123"},
        )
        assert changed.status_code == 200
        assert c.post(
            "/api/login",
            json={"email": "team-member@example.test", "password": "InitialPassword123"},
        ).status_code == 401
        assert c.post(
            "/api/login",
            json={"email": "team-member@example.test", "password": "NewPassword123"},
        ).status_code == 200

        reset = c.patch(
            f"/api/staff/{staff_id}/password",
            headers=owner,
            json={"password": "ResetPassword123"},
        )
        assert reset.status_code == 200
        assert c.post(
            "/api/login",
            json={"email": "team-member@example.test", "password": "ResetPassword123"},
        ).status_code == 200

        deactivated = c.delete(f"/api/staff/{staff_id}", headers=owner)
        assert deactivated.status_code == 200
        assert c.post(
            "/api/login",
            json={"email": "team-member@example.test", "password": "ResetPassword123"},
        ).status_code == 401

        owner_row = c.get("/api/me", headers=owner).json()
        owner_staff_id = c.get("/api/staff", headers=owner).json()
        assert owner_row["role"] == "owner"
        assert all(row["role"] != "owner" or row["id"] == owner_row["id"] for row in owner_staff_id)
        assert c.delete(
            f"/api/staff/{owner_row['id']}",
            headers=owner,
        ).status_code == 400


def test_technician_restrictions():
    with TestClient(app) as c:
        owner = register(c, "owner2@example.test", "Company C")
        cid = c.post("/api/customers", headers=owner, json={"name": "Client"}).json()["id"]
        staff = c.post(
            "/api/staff",
            headers=owner,
            json={"name": "Technician", "email": "tech@example.test", "password": "SafePassword456", "role": "technician"},
        )
        assert staff.status_code == 201
        uid = staff.json()["id"]
        tech_token = c.post("/api/login", json={"email": "tech@example.test", "password": "SafePassword456"}).json()["token"]
        tech = {"Authorization": "Bearer " + tech_token}
        assigned = c.post("/api/jobs", headers=owner, json={"customer_id": cid, "title": "Assigned", "assigned_to": uid}).json()["id"]
        unassigned = c.post("/api/jobs", headers=owner, json={"customer_id": cid, "title": "Other"}).json()["id"]
        assert len(c.get("/api/jobs", headers=tech).json()) == 1
        assert c.patch(f"/api/jobs/{unassigned}/status", headers=tech, json={"status": "completed"}).status_code == 403
        assert c.patch(f"/api/jobs/{assigned}/status", headers=tech, json={"status": "completed"}).status_code == 200
        assert c.get("/api/documents/invoices", headers=tech).status_code == 403
        assert c.get("/api/customers", headers=tech).status_code == 403
        assert c.post("/api/customers", headers=tech, json={"name": "Cannot"}).status_code == 403
        assert c.post("/api/staff", headers=tech, json={"name": "Evil", "email": "evil@example.test", "password": "Password12345"}).status_code == 403
        assert c.get("/api/activity", headers=tech).status_code == 403
        assert c.get(f"/api/jobs/{unassigned}/notes", headers=tech).status_code == 403
        assert c.post(f"/api/jobs/{unassigned}/notes", headers=tech, json={"body": "Nope"}).status_code == 403
        assert c.post(f"/api/jobs/{assigned}/notes", headers=tech, json={"body": "Done"}).status_code == 201
        assert len(c.get(f"/api/jobs/{assigned}/notes", headers=tech).json()) == 1
        assert c.get("/api/overview", headers=tech).json() == {"active_jobs": 0, "completed_jobs": 1}


def test_service_catalog_and_job_notes_are_isolated():
    with TestClient(app) as c:
        a = register(c, "upgrade_a@example.test", "Upgrade A")
        b = register(c, "upgrade_b@example.test", "Upgrade B")
        cust = c.post("/api/customers", headers=a, json={"name": "Pool owner"}).json()["id"]
        job = c.post("/api/jobs", headers=a, json={"customer_id": cust, "title": "Filter repair"}).json()["id"]
        service = c.post("/api/services", headers=a, json={"name": "Pool inspection", "price_cents": 8900, "duration_minutes": 45})
        assert service.status_code == 201
        sid = service.json()["id"]
        assert len(c.get("/api/services", headers=a).json()) == 1
        assert c.get("/api/services", headers=b).json() == []
        assert c.put(f"/api/services/{sid}", headers=b, json={"name": "Tampered"}).status_code == 404
        assert c.post(f"/api/jobs/{job}/notes", headers=a, json={"body": "Bring new cartridge"}).status_code == 201
        notes = c.get(f"/api/jobs/{job}/notes", headers=a)
        assert notes.status_code == 200 and len(notes.json()) == 1
        assert c.get(f"/api/jobs/{job}/notes", headers=b).status_code == 404
        assert c.post(f"/api/jobs/{job}/notes", headers=b, json={"body": "Intruder"}).status_code == 404
        assert c.get("/api/activity", headers=a).status_code == 200


def test_logout_revokes_only_this_session():
    with TestClient(app) as c:
        first = register(c, "logout@example.test", "Session Test")
        second = c.post("/api/login", json={"email": "logout@example.test", "password": "LongPassword123!"}).json()["token"]
        assert c.post("/api/logout", headers=first).is_success
        assert c.get("/api/me", headers=first).status_code == 401
        assert c.get("/api/me", headers={"Authorization": "Bearer " + second}).is_success


def test_attempts_are_scoped_and_expire(monkeypatch, tmp_path):
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "limits.db"))
    main.init_db()
    monkeypatch.setattr(main, "time", SimpleNamespace(time=lambda: 112))
    assert main.reserve_attempt("local", "login", "test", 1) == 0
    assert main.reserve_attempt("local", "login", "test", 1) == 8
    assert main.reserve_attempt("other", "login", "test", 1) == 0
    assert main.reserve_attempt("local", "register", "test", 1) == 0
    monkeypatch.setattr(main, "time", SimpleNamespace(time=lambda: 120))
    assert main.reserve_attempt("local", "login", "test", 1) == 0


def test_resolve_secret_fail_closed():
    for bad in ("", "short", "REPLACE_WITH_A_RANDOM_SECRET", "test-secret-please-do-not-use-in-production"):
        try:
            resolve_secret(secret=bad, app_env="production")
        except RuntimeError:
            pass
        else:
            raise AssertionError(f"Expected RuntimeError for secret={bad!r}")

    strong = "a" * 32
    assert resolve_secret(secret=strong, app_env="production") == strong
    dev_fallback = resolve_secret(secret="", app_env="development")
    assert len(dev_fallback) >= 32


def test_parse_cors_origins_rejects_wildcard():
    try:
        parse_cors_origins("*")
    except RuntimeError:
        pass
    else:
        raise AssertionError("Wildcard origin must fail closed")

    try:
        parse_cors_origins("https://app.example.com, *")
    except RuntimeError:
        pass
    else:
        raise AssertionError("Wildcard origin in list must fail closed")

    assert parse_cors_origins("https://app.example.com/") == ["https://app.example.com"]


def test_cookie_auth_flags_and_csrf_protection():
    with TestClient(app) as c:
        reg = c.post(
            "/api/register",
            json={"company": "Cookie Co", "name": "Cookie Owner", "email": "cookie@example.test", "password": "LongPassword123!"},
        )
        assert reg.status_code == 200
        set_cookies = reg.headers.get_list("set-cookie")
        session_cookie_hdr = next(h for h in set_cookies if h.startswith("ff_session="))
        csrf_cookie_hdr = next(h for h in set_cookies if h.startswith("ff_csrf="))
        assert "HttpOnly" in session_cookie_hdr
        assert "samesite=lax" in session_cookie_hdr.lower()
        assert "HttpOnly" not in csrf_cookie_hdr
        assert "samesite=lax" in csrf_cookie_hdr.lower()

        csrf_val = c.cookies.get("ff_csrf")
        assert csrf_val
        assert c.get("/api/me").status_code == 200

        # Cookie auth mutating requests must fail without valid CSRF token or with mismatched Origin
        assert c.post("/api/customers", json={"name": "No CSRF"}).status_code == 403
        assert c.post("/api/customers", headers={"X-CSRF-Token": "wrong"}, json={"name": "Bad CSRF"}).status_code == 403
        assert (
            c.post(
                "/api/customers",
                headers={"X-CSRF-Token": csrf_val, "Origin": "https://evil.example"},
                json={"name": "Bad Origin"},
            ).status_code
            == 403
        )
        ok = c.post(
            "/api/customers",
            headers={"X-CSRF-Token": csrf_val, "Origin": "http://testserver"},
            json={"name": "Valid Cookie Customer"},
        )
        assert ok.status_code == 201

        out = c.post("/api/logout", headers={"X-CSRF-Token": csrf_val})
        assert out.status_code == 200
        assert c.get("/api/me").status_code == 401


def test_health_and_security_headers():
    with TestClient(app) as c:
        for endpoint in ("/health", "/api/health"):
            res = c.get(endpoint)
            assert res.status_code == 200
            assert res.json() == {"status": "ok", "database": "ok"}
            assert res.headers.get("cache-control") == "no-store"

        home = c.get("/")
        assert home.status_code == 200
        assert home.headers.get("x-content-type-options") == "nosniff"
        assert home.headers.get("x-frame-options") == "DENY"
        assert home.headers.get("referrer-policy") == "strict-origin-when-cross-origin"
        csp = home.headers.get("content-security-policy", "")
        assert "script-src 'self'" in csp
        assert "'unsafe-inline'" not in csp
        assert "frame-ancestors 'none'" in csp


def test_static_files_path_traversal_blocked():
    with TestClient(app) as c:
        assert c.get("/static/../main.py").status_code == 404
        assert c.get("/static/%2e%2e/main.py").status_code == 404


def test_input_validation_like_escaping_and_cross_tenant_refs():
    with TestClient(app) as c:
        assert (
            c.post(
                "/api/register",
                json={"company": "   ", "name": "Test Owner", "email": "ws@example.test", "password": "LongPassword123!"},
            ).status_code
            == 422
        )
        assert (
            c.post(
                "/api/register",
                json={"company": "Valid Co", "name": "Test Owner", "email": "not-an-email", "password": "LongPassword123!"},
            ).status_code
            == 422
        )
        owner_a = register(c, "val_a@example.test", "Val Co A")
        owner_b = register(c, "val_b@example.test", "Val Co B")
        assert c.post("/api/staff", headers=owner_a, json={"name": "Bad Email", "email": "nope", "password": "LongPassword123!"}).status_code == 422

        c.post("/api/customers", headers=owner_a, json={"name": "100% Clean"})
        c.post("/api/customers", headers=owner_a, json={"name": "Regular Customer"})
        matches = c.get("/api/customers", headers=owner_a, params={"q": "%"}).json()
        assert [m["name"] for m in matches] == ["100% Clean"]

        b_staff = c.post(
            "/api/staff",
            headers=owner_b,
            json={"name": "Other Tech", "email": "btech@example.test", "password": "LongPassword123!", "role": "technician"},
        ).json()["id"]
        cust_a = c.get("/api/customers", headers=owner_a).json()[0]["id"]
        assert c.post("/api/jobs", headers=owner_a, json={"customer_id": cust_a, "title": "Cross tech", "assigned_to": b_staff}).status_code == 404

        cust_a2 = c.post("/api/customers", headers=owner_a, json={"name": "Second Client"}).json()["id"]
        job_a = c.post("/api/jobs", headers=owner_a, json={"customer_id": cust_a, "title": "Job 1"}).json()["id"]
        assert (
            c.post(
                "/api/documents/invoices",
                headers=owner_a,
                json={"customer_id": cust_a2, "job_id": job_a, "title": "Mismatch", "amount_cents": 100},
            ).status_code
            == 422
        )
        assert (
            c.post(
                "/api/documents/invoices",
                headers=owner_a,
                json={"customer_id": cust_a, "title": "Bad date", "amount_cents": 100, "due_date": "not-a-date"},
            ).status_code
            == 422
        )


def test_registration_toggle(monkeypatch):
    monkeypatch.setattr(main, "ALLOW_REGISTRATION", False)
    with TestClient(app) as c:
        res = c.post(
            "/api/register",
            json={"company": "Blocked Co", "name": "Blocked Owner", "email": "blocked@example.test", "password": "LongPassword123!"},
        )
        assert res.status_code == 403


def test_token_tampering_and_expiry():
    with TestClient(app) as c:
        headers = register(c, "token@example.test", "Token Co")
        token = headers["Authorization"].split(" ")[1]
        raw, sig = token.split(".")
        bad_sig = sig[:-1] + ("0" if sig[-1] != "0" else "1")
        assert c.get("/api/me", headers={"Authorization": f"Bearer {raw}.{bad_sig}"}).status_code == 401
        assert c.get("/api/me", headers={"Authorization": "Bearer malformed"}).status_code == 401

        expired_payload = {"nonce": "abc", "uid": 1, "cid": 1, "exp": int(time.time()) - 10}
        exp_raw = base64.urlsafe_b64encode(json.dumps(expired_payload, separators=(",", ":")).encode()).decode().rstrip("=")
        exp_sig = hmac.new(main.SECRET.encode(), exp_raw.encode(), hashlib.sha256).hexdigest()
        assert c.get("/api/me", headers={"Authorization": f"Bearer {exp_raw}.{exp_sig}"}).status_code == 401

        bad_type_payload = {"nonce": "abc", "uid": True, "cid": 1, "exp": int(time.time()) + 60}
        type_raw = base64.urlsafe_b64encode(json.dumps(bad_type_payload, separators=(",", ":")).encode()).decode().rstrip("=")
        type_sig = hmac.new(main.SECRET.encode(), type_raw.encode(), hashlib.sha256).hexdigest()
        assert c.get("/api/me", headers={"Authorization": f"Bearer {type_raw}.{type_sig}"}).status_code == 401


def test_frontend_has_no_innerhtml_or_inline_handlers():
    static_dir = Path(__file__).resolve().parent.parent / "app" / "static"
    js_text = (static_dir / "app.js").read_text(encoding="utf-8")
    html_text = (static_dir / "index.html").read_text(encoding="utf-8")
    for forbidden in ("innerHTML", "outerHTML", "document.write", "insertAdjacentHTML"):
        assert forbidden not in js_text
        assert forbidden not in html_text
    assert not re.search(r"\son[a-z]+\s*=", html_text, flags=re.IGNORECASE)
