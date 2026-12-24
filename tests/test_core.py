import pytest
from auth_middleware.core import (Request, build_chain, response,
    TokenStore, auth_middleware, require_role, parse_cookie_header,
    validate_session_cookie, build_northharvest_app)

def bearer(token):
    return {"Authorization": f"Bearer {token}"}

def test_public_path_needs_no_token():
    app, _, _ = build_northharvest_app()
    assert app(Request("GET", "/health"))["status"] == 200

def test_missing_token_401():
    app, _, _ = build_northharvest_app()
    r = app(Request("GET", "/orders"))
    assert r["status"] == 401
    assert r["headers"]["WWW-Authenticate"] == "Bearer"

def test_valid_token_reaches_handler():
    app, _, _ = build_northharvest_app()
    r = app(Request("GET", "/orders", headers=bearer("nh-token-asha")))
    assert r["status"] == 200 and r["body"]["user"] == "asha"

def test_unknown_token_401():
    app, _, _ = build_northharvest_app()
    assert app(Request("GET", "/orders", headers=bearer("nope")))["status"] == 401

def test_expired_token_401_with_reason():
    app, _, _ = build_northharvest_app(now=1000)
    r = app(Request("GET", "/orders", headers=bearer("nh-token-old")))
    assert r["status"] == 401 and r["body"]["error"] == "token expired"

def test_malformed_auth_header_401():
    app, _, _ = build_northharvest_app()
    r = app(Request("GET", "/orders", headers={"Authorization": "Basic abc"}))
    assert r["status"] == 401

def test_admin_role_allows_admin():
    _, admin_app, _ = build_northharvest_app()
    r = admin_app(Request("GET", "/admin", headers=bearer("nh-token-ravi")))
    assert r["status"] == 200

def test_admin_role_blocks_viewer_403():
    _, admin_app, _ = build_northharvest_app()
    r = admin_app(Request("GET", "/admin", headers=bearer("nh-token-asha")))
    assert r["status"] == 403

def test_request_id_header_echoed():
    app, _, _ = build_northharvest_app()
    r = app(Request("GET", "/health", headers={"X-Request-Id": "req-42"}))
    assert r["headers"]["X-Request-Id"] == "req-42"

def test_logging_middleware_records_start_and_done():
    app, _, log = build_northharvest_app()
    app(Request("GET", "/health"))
    assert log == ["start GET /health", "done GET /health -> 200"]

def test_short_circuit_skips_handler():
    calls = []
    def handler(req):
        calls.append(1)
        return response(200, {})
    def blocker(req, nxt):
        return response(418, {"error": "blocked"})
    app = build_chain([blocker], handler)
    assert app(Request("GET", "/x"))["status"] == 418
    assert calls == []

def test_middleware_order_is_outside_in():
    order = []
    def make(name):
        def mw(req, nxt):
            order.append(f"{name}-in")
            result = nxt(req)
            order.append(f"{name}-out")
            return result
        return mw
    app = build_chain([make("a"), make("b")], lambda req: response(200, {}))
    app(Request("GET", "/x"))
    assert order == ["a-in", "b-in", "b-out", "a-out"]

def test_parse_cookie_header():
    assert parse_cookie_header("session=abc; theme=dark") == {"session": "abc", "theme": "dark"}

def test_parse_cookie_header_empty():
    assert parse_cookie_header("") == {}

def test_good_session_cookie_passes():
    cookie = "session=abc; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=3600"
    assert validate_session_cookie(cookie) == []

def test_cookie_missing_httponly_flagged():
    problems = validate_session_cookie("session=abc; Secure; SameSite=Lax; Path=/")
    assert "missing HttpOnly" in problems

def test_cookie_missing_secure_flagged():
    problems = validate_session_cookie("session=abc; HttpOnly; SameSite=Lax; Path=/")
    assert "missing Secure" in problems

def test_cookie_samesite_none_needs_secure():
    problems = validate_session_cookie(
        "session=abc; HttpOnly; SameSite=None; Path=/", require_secure=False)
    assert "SameSite=None requires Secure" in problems

def test_cookie_bad_max_age_flagged():
    problems = validate_session_cookie(
        "session=abc; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=soon")
    assert "Max-Age must be an integer" in problems

def test_cookie_missing_path_flagged():
    problems = validate_session_cookie("session=abc; HttpOnly; Secure; SameSite=Lax")
    assert "missing Path" in problems

def test_require_role_without_identity_401():
    app = build_chain([require_role("admin")], lambda req: response(200, {}))
    assert app(Request("GET", "/admin"))["status"] == 401
