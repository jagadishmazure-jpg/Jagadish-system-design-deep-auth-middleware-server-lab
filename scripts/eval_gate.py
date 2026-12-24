import pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from auth_middleware.core import Request, build_northharvest_app, validate_session_cookie
app, admin_app, _ = build_northharvest_app(now=1000)
assert app(Request("GET", "/health"))["status"] == 200
assert app(Request("GET", "/orders"))["status"] == 401
assert admin_app(Request("GET", "/admin", headers={"Authorization": "Bearer nh-token-asha"}))["status"] == 403
assert validate_session_cookie("session=abc; HttpOnly; Secure; SameSite=Lax; Path=/") == []
print("PASS auth middleware gate: chain, auth, roles, cookie validation verified")
